//! What the binary hands the config manager, because `config` cannot call the binary: the crate map
//! runs the other way. Each call is a trait at this seam, and the binary implements it on a type of
//! its own. A trait with one method also takes a closure of its signature, for a test.
//!
//! [`Preflight`], [`Check`], [`Committed`] and [`ZonesCommitted`] are called with the lock of the
//! applier held. So none of them may submit a command or reconcile, which would wait for a lock its
//! own caller holds, and none may be slow: a configuration change is rare, and while one runs no
//! other change can be applied.
//!
//! A freeze calls [`UpdatesWaiting`] before it takes that lock, and calls `open` after it lets the
//! lock go, so the updates that it waits for can take the lock and apply. Each of its methods only
//! reads or marks the queue, and none may wait for the applier.

use std::sync::Arc;
use std::time::Duration;

use crate::live::Snapshot;

/// Why this machine refuses to serve a generation: the stage of its checks that refused, with the
/// words that the operator reads.
///
/// Each variant shows its words alone, so a refusal reads the same in the answer, the ledger and the
/// history of revisions, whatever its stage.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MachineRefusal {
    /// A setting of `node.toml`, or a rule across the files, that this node cannot run: the console
    /// where this build holds none, a DNS-01 name with no place for its record, an outbound address
    /// that the machine does not hold, or a forwarder that points back at this server.
    #[error("{0}")]
    Node(String),
    /// An encrypted forwarder where the trust store of the machine gave no root.
    #[error("{0}")]
    TrustStore(String),
    /// The certificate files of the TLS listeners do not read, or are not safe to serve.
    #[error("{0}")]
    Certificate(String),
    /// A device that a listen entry names does not take the probe.
    #[error("{0}")]
    Device(String),
    /// A listener does not bind. Only a preflight gives it, because a check binds nothing.
    #[error("{0}")]
    Bind(String),
}

/// What has to succeed before a generation becomes current.
///
/// Binding a listener is the case this exists for. It fails for reasons that are facts about the
/// machine rather than about the configuration, and it must fail **before** anything is published:
/// a snapshot promising a listener that does not exist is worse than a change that did not happen.
pub trait Preflight: Send + Sync {
    /// Check `snapshot`, after validation and before anything is written. `Ok` means the change can
    /// be served. The refusal is what to tell the operator, and the command is refused with it in the
    /// audit log.
    fn preflight(&self, snapshot: &Snapshot) -> Result<(), MachineRefusal>;
}

impl<F> Preflight for F
where
    F: Fn(&Snapshot) -> Result<(), MachineRefusal> + Send + Sync,
{
    fn preflight(&self, snapshot: &Snapshot) -> Result<(), MachineRefusal> {
        self(snapshot)
    }
}

/// The half of a [`Preflight`] that binds nothing, for a dry run, which holds no port.
pub trait Check: Send + Sync {
    /// Check `snapshot` as far as a check that binds nothing can say. It never refuses with
    /// [`MachineRefusal::Bind`].
    fn check(&self, snapshot: &Snapshot) -> Result<(), MachineRefusal>;
}

impl<F> Check for F
where
    F: Fn(&Snapshot) -> Result<(), MachineRefusal> + Send + Sync,
{
    fn check(&self, snapshot: &Snapshot) -> Result<(), MachineRefusal> {
        self(snapshot)
    }
}

/// What makes a new generation the one being served.
///
/// It returns nothing, because there is nothing it can refuse: what could fail was done by the
/// preflight, and everything here is a pointer write or handing an already-bound socket to a task.
pub trait Committed: Send + Sync {
    /// Serve `snapshot`. It runs before the publish, and reading `Live` instead of the argument
    /// would find the generation before this one: the publish follows this, so that a revision a
    /// reader can see is a revision the query path is already running.
    fn commit(&self, snapshot: &Snapshot);
}

impl<F> Committed for F
where
    F: Fn(&Snapshot) + Send + Sync,
{
    fn commit(&self, snapshot: &Snapshot) {
        self(snapshot);
    }
}

/// What makes the zones of an RFC 2136 update the ones being served, before they are published.
///
/// An update changes the zones and nothing else, and it makes no revision. So this reloads the zones
/// alone. A freeze, a thaw and the commands of the witness publish their zones through it too.
pub trait ZonesCommitted: Send + Sync {
    /// Serve `zones`.
    fn commit_zones(&self, zones: &Arc<zone::Zones>);
}

impl<F> ZonesCommitted for F
where
    F: Fn(&Arc<zone::Zones>) + Send + Sync,
{
    fn commit_zones(&self, zones: &Arc<zone::Zones>) {
        self(zones);
    }
}

/// The queue of updates of the query path, as a freeze reads it: how many updates of a zone the
/// query path let in that the command applier has not answered, and how long one of them waits at
/// most, which is the deadline of its query.
///
/// A freeze waits until the queue of its zone is empty, at most for that deadline, before it takes
/// the lock of the applier, so an update that the query path let in before the freeze applies
/// before it rather than meeting it ([`crate::ConfigManager::freeze`]). Without it, as for the
/// command line offline, there is no queue and the freeze waits for nothing.
pub trait UpdatesWaiting: Send + Sync {
    /// How many updates of `zone` wait for the command applier.
    fn waiting(&self, zone: &zone::ZoneId) -> usize;

    /// The longest that a freeze of `zone` waits for its queue from now: until the latest deadline
    /// of an update of the zone that holds a place, as its query took it.
    fn longest(&self, zone: &zone::ZoneId) -> Duration;

    /// Close the queue of `zone` for a freeze that begins, so it takes no new update from then on
    /// and its count can only fall. The query path refuses such an update as an update of a frozen
    /// zone. Without it, an update let in after the count read zero would meet the freeze though
    /// the query path let it in while the zone was thawed.
    fn close(&self, zone: &zone::ZoneId);

    /// End one [`UpdatesWaiting::close`] of the queue of `zone`, whatever the freeze came to.
    fn open(&self, zone: &zone::ZoneId);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::MachineRefusal;
    use crate::command::CommandError;
    use crate::command::tests::{command, id, manager, replace};

    /// How a stage makes its refusal from its words.
    type Stage = fn(String) -> MachineRefusal;

    /// A save that a preflight refuses keeps the words of the refusal alone, whatever its stage, in
    /// the error of the save and in the row of the ledger. So the stage of a refusal never shows in
    /// what the operator reads. Break: give one variant a prefix, such as `#[error("bind: {0}")]`.
    #[test]
    fn a_refusal_reads_as_its_words_alone_at_every_stage() {
        let cases: [(Stage, &str); 5] = [
            (MachineRefusal::Node, "node.toml: the node refuses it"),
            (MachineRefusal::TrustStore, "server.toml: no root checks it"),
            (
                MachineRefusal::Certificate,
                "the certificate file does not read",
            ),
            (MachineRefusal::Device, "no device named it exists"),
            (MachineRefusal::Bind, "the port is in use"),
        ];
        for (stage, words) in cases {
            let (_dir, manager) = manager();
            let manager =
                manager.with_preflight(Box::new(move |snapshot: &crate::Snapshot| match snapshot
                    .server
                    .max_retries()
                {
                    7 => Err(stage(words.to_string())),
                    _ => Ok(()),
                }));
            manager.adopt(100).unwrap();
            let error = manager
                .submit(
                    command("refused", replace("server.toml", "max_retries = 7\n")),
                    200,
                )
                .expect_err("the preflight refuses it");
            assert!(
                error.to_string().ends_with(&format!(": {words}")),
                "{error}"
            );
            let Some(CommandError::AlreadyFailed { problem, .. }) =
                manager.repeat_of(&id("refused")).unwrap()
            else {
                panic!("a refusal in the ledger: {words}");
            };
            assert_eq!(
                problem,
                format!("configuration, setting configuration: {words}")
            );
        }
    }
}
