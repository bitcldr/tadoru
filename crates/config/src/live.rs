//! The running configuration: built once per generation, published, and read
//! without a lock.
//!
//! A generation on disk is text. This is what the running server reads instead:
//! one immutable value holding everything a query needs, replaced whole when a
//! generation activates. Immutable is what makes the read path lock-free, and
//! whole is what makes it consistent, because there is no moment at which a
//! query holds one snapshot for the forwarder list and another for the cache
//! policy.
//!
//! See `docs/03-config-store-and-api/07-hot-reload.md`.

use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio::sync::watch;

use crate::blocking::Blocking;
use crate::node::Node;
use crate::server::Server;

/// Everything the running server reads, from one generation.
///
/// `clients` and `blocking` join it in phase 04, which is where those files
/// arrive. `node` is here beside `server` because the listener reconciler reads
/// it, and a reconciler that read the file instead could act on a generation
/// that is not the one being published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// The generation this was built from.
    pub revision: u64,
    pub node: Node,
    pub server: Server,
    /// What this revision blocks: the sources it names, and the operator's own entries
    /// compiled (`04-blocking-and-first-deploy/01-blocklist-engine.md`). The entries travel
    /// here rather than by a path of their own, so a request reads entries and settings from
    /// one revision.
    pub blocking: Blocking,
}

impl Snapshot {
    /// Four arguments rather than three and a setter, so a caller cannot publish a
    /// revision whose blocking is silently the default.
    pub fn new(revision: u64, node: Node, server: Server, blocking: Blocking) -> Self {
        Self {
            revision,
            node,
            server,
            blocking,
        }
    }
}

/// The published snapshot, and a signal that it changed.
///
/// One pointer swap publishes a generation. A query that started before the swap
/// finishes on the old snapshot, which is correct: it was answered under the
/// configuration that was current when it arrived.
///
/// The signal carries the revision number and nothing else. A `watch` channel
/// can skip intermediate values, which is exactly right for "there is something
/// newer" and exactly wrong for anything ordered, so nothing ordered goes
/// through it (`00-project/01-architecture.md`).
#[derive(Debug)]
pub struct Live {
    current: ArcSwap<Snapshot>,
    changed: watch::Sender<u64>,
}

impl Live {
    /// A pointer with nothing published yet.
    ///
    /// Revision zero and the compiled-in defaults, which is not a configuration
    /// anybody asked for. It exists because the config manager holds this
    /// pointer and the first snapshot is built from files that same manager has
    /// to recover first. Nothing is served from it: the binary publishes the
    /// snapshot it loaded before it starts a listener, and revision zero is a
    /// revision no generation ever has.
    pub fn starting() -> Self {
        Self::new(Snapshot::new(
            Self::NOTHING_PUBLISHED,
            Node::default(),
            Server::default(),
            Blocking::default(),
        ))
    }

    /// The revision of a pointer nothing has been published to.
    pub const NOTHING_PUBLISHED: u64 = 0;

    pub fn new(snapshot: Snapshot) -> Self {
        let revision = snapshot.revision;
        Self {
            current: ArcSwap::from_pointee(snapshot),
            changed: watch::Sender::new(revision),
        }
    }

    /// What is running. Lock-free, and called on every query.
    pub fn load(&self) -> arc_swap::Guard<Arc<Snapshot>> {
        self.current.load()
    }

    /// What is running, as an owned handle for a caller that holds it a while.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.current.load_full()
    }

    pub fn revision(&self) -> u64 {
        self.load().revision
    }

    /// Put a new snapshot in force, and say so.
    ///
    /// The swap comes first and the signal second. A reconciler woken by the
    /// signal reads the pointer, so the other order would wake it to read what
    /// it had already seen.
    pub fn publish(&self, snapshot: Snapshot) {
        let revision = snapshot.revision;
        self.current.store(Arc::new(snapshot));
        // A send with no receivers is not a failure. Nothing has to be
        // reconciled on a server with no listeners to reconcile, and the
        // pointer is published either way.
        let _ = self.changed.send(revision);
    }

    /// A receiver that wakes when a new revision is published.
    pub fn changed(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn snapshot(revision: u64) -> Snapshot {
        Snapshot::new(
            revision,
            Node::default(),
            Server::default(),
            Blocking::default(),
        )
    }

    #[test]
    fn what_is_published_is_what_is_read() {
        let live = Live::new(snapshot(1));
        assert_eq!(live.revision(), 1);

        live.publish(snapshot(2));
        assert_eq!(live.revision(), 2);
        assert_eq!(live.load().revision, 2);
    }

    /// A reader that took a snapshot keeps it across a publish, which is what
    /// makes a query in flight finish under the configuration it started with.
    #[test]
    fn a_snapshot_already_taken_does_not_change_underneath_its_reader() {
        let live = Live::new(snapshot(1));
        let held = live.snapshot();

        live.publish(snapshot(2));

        assert_eq!(held.revision, 1, "the value a reader holds was rewritten");
        assert_eq!(live.revision(), 2);
    }

    #[tokio::test]
    async fn a_publish_wakes_a_watcher_with_the_revision() {
        let live = Live::new(snapshot(1));
        let mut changed = live.changed();
        assert_eq!(*changed.borrow(), 1);

        live.publish(snapshot(7));
        changed.changed().await.unwrap();
        assert_eq!(*changed.borrow(), 7);
    }

    /// The channel carries the latest revision and not a queue of them. A
    /// reconciler that missed 8 and sees 9 does the right thing, because 9 is
    /// the truth.
    #[tokio::test]
    async fn a_watcher_that_missed_one_sees_the_latest() {
        let live = Live::new(snapshot(1));
        let mut changed = live.changed();

        live.publish(snapshot(8));
        live.publish(snapshot(9));

        changed.changed().await.unwrap();
        assert_eq!(*changed.borrow(), 9);
    }

    /// Nothing listening is not a failure. The pointer is published either way.
    #[test]
    fn publishing_with_nobody_listening_still_publishes() {
        let live = Live::new(snapshot(1));
        live.publish(snapshot(2));
        assert_eq!(live.revision(), 2);
    }
}
