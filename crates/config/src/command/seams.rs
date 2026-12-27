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

use std::time::Duration;

use settings::live::Snapshot;

mod key_files;

pub use key_files::{
    KeyCommit, KeyFileFault, KeyFileLook, KeyFiles, KeyRetirement, KeyStand, OpenKeyFiles,
    RetiredFiles, RetiredName,
};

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
    /// An encrypted forwarder, or an encrypted primary of a secondary that names no pin, where the
    /// trust store of the machine gave no root.
    #[error("{0}")]
    TrustStore(String),
    /// The certificate files of the TLS listeners do not read, or are not safe to serve. The
    /// setting is that of the file, such as `tls_pkcs12_file`.
    #[error("{0}")]
    Certificate(SettingRefusal),
    /// A device that a listen entry names does not take the probe. The setting is the list of the
    /// entry, such as `listen`.
    #[error("{0}")]
    Device(SettingRefusal),
    /// A listener does not bind. Only a preflight gives it, because a check binds nothing. The
    /// setting is the list of the entry, such as `tls_listen`, or `http_socket` or
    /// `tls_self_signed`.
    #[error("{0}")]
    Bind(SettingRefusal),
}

impl MachineRefusal {
    /// The setting of `node.toml` that this refusal is about, or `None` where it is about the
    /// configuration as a whole: a rule of `node.toml` or across the files, or the trust store.
    pub fn setting(&self) -> Option<&'static str> {
        match self {
            Self::Node(_) | Self::TrustStore(_) => None,
            Self::Certificate(refused) | Self::Device(refused) | Self::Bind(refused) => {
                Some(refused.setting)
            }
        }
    }
}

/// The words of a refusal of this machine, with the setting of `node.toml` that they are about: a
/// listen list, or the setting of a certificate file. It shows its words alone, which name the
/// entry or the file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{words}")]
pub struct SettingRefusal {
    setting: &'static str,
    words: String,
}

impl SettingRefusal {
    /// The refusal of `setting` with `words`.
    pub fn new(setting: &'static str, words: impl Into<String>) -> Self {
        Self {
            setting,
            words: words.into(),
        }
    }

    /// The setting of `node.toml` that the refusal is about.
    pub fn setting(&self) -> &'static str {
        self.setting
    }

    /// The words of the refusal.
    pub fn words(&self) -> &str {
        &self.words
    }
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

    /// [`Preflight::preflight`] in the save or the recovery of the command `command`. A source
    /// that reads a secret staged with one command reads it in the checks of that command alone,
    /// and needs to know which command runs. A dry run has no command, and calls
    /// [`Check::check`]. The default forgets the command.
    fn preflight_for(
        &self,
        snapshot: &Snapshot,
        command: &tadoru_core::CommandId,
    ) -> Result<(), MachineRefusal> {
        let _ = command;
        self.preflight(snapshot)
    }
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

/// The queue of updates of the query path, as a freeze reads it: how many updates of a zone the
/// query path let in that the command applier has not answered, and how long one of them waits at
/// most, which is the deadline of its query.
///
/// A freeze waits until the queue of its zone is empty, at most for that deadline, before it takes
/// the lock of the applier, so an update that the query path let in before the freeze applies
/// before it rather than meeting it ([`crate::ZonesHandle::freeze`]). Without it, as for the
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

    /// Put `zone` in doubt for a command with no known result that no client owns, one that the start
    /// found or a write of the server, until the value drops. While a zone is in doubt, the query path does not say by itself that an update of it
    /// failed.
    fn doubt(&self, zone: &zone::ZoneId) -> DoubtShare;

    /// Whether `zone` is in doubt.
    fn in_doubt(&self, zone: &zone::ZoneId) -> bool;
}

/// One share in the doubt of a zone, which ends as this drops. The value is the share alone.
pub type DoubtShare = Box<dyn std::any::Any + Send + Sync>;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{MachineRefusal, SettingRefusal};
    use crate::command::CommandError;
    use crate::command::tests::{command, manager, replace};
    use tadoru_core::UnixSeconds;

    /// How a stage makes its refusal from its words.
    type Stage = fn(String) -> MachineRefusal;

    /// The five stages, each with its words, and the file and the setting that its refusal names:
    /// the config root and `configuration` for a rule of the node and the trust store, and
    /// `node.toml` and its setting for a certificate file, a device and a bind.
    fn stages() -> [(Stage, &'static str, Option<&'static str>); 5] {
        [
            (MachineRefusal::Node, "node.toml: the node refuses it", None),
            (
                MachineRefusal::TrustStore,
                "server.toml: no root checks it",
                None,
            ),
            (
                |words| MachineRefusal::Certificate(SettingRefusal::new("tls_pkcs12_file", words)),
                "the certificate file does not read",
                Some("tls_pkcs12_file"),
            ),
            (
                |words| MachineRefusal::Device(SettingRefusal::new("listen", words)),
                "no device named it exists",
                Some("listen"),
            ),
            (
                |words| MachineRefusal::Bind(SettingRefusal::new("tls_listen", words)),
                "the port is in use",
                Some("tls_listen"),
            ),
        ]
    }

    /// A save that a preflight refuses keeps the words of the refusal alone, whatever its stage, in
    /// the error of the save and in the row of the ledger. So the stage of a refusal never shows in
    /// what the operator reads. Break: give one variant a prefix, such as `#[error("bind: {0}")]`.
    #[test]
    fn a_refusal_reads_as_its_words_alone_at_every_stage() {
        for (stage, words, setting) in stages() {
            let (_dir, manager) = manager();
            let manager =
                manager.with_preflight(Box::new(
                    move |snapshot: &settings::Snapshot| match snapshot.server.max_retries() {
                        7 => Err(stage(words.to_string())),
                        _ => Ok(()),
                    },
                ));
            manager.adopt(UnixSeconds::new(100)).unwrap();
            let error = manager
                .submit(
                    command("refused", replace("server.toml", "max_retries = 7\n")),
                    UnixSeconds::new(200),
                )
                .expect_err("the preflight refuses it");
            assert!(
                error.to_string().ends_with(&format!(": {words}")),
                "{error}"
            );
            let Some(CommandError::AlreadyFailed { problem, .. }) = manager
                .repeat_of(&command("refused", crate::Payload::Adopt))
                .unwrap()
            else {
                panic!("a refusal in the ledger: {words}");
            };
            let named = match setting {
                Some(setting) => format!("node.toml, setting {setting}"),
                None => String::from("configuration, setting configuration"),
            };
            assert_eq!(problem, format!("{named}: {words}"));
        }
    }

    /// A refusal of a certificate file, of a device or of a bind names `node.toml` under the config
    /// root and the setting that the binary gave, in the save and in the dry run alike. A rule of
    /// the node and the trust store name the config root and `configuration`. Break: name the
    /// config root and `configuration` for every stage in `hook_refusal`.
    #[test]
    fn a_refusal_of_the_machine_names_the_setting_of_node_toml() {
        for (stage, words, setting) in stages() {
            let (_dir, manager) = manager();
            let refuses = move |snapshot: &settings::Snapshot| match snapshot.server.max_retries() {
                7 => Err(stage(words.to_string())),
                _ => Ok(()),
            };
            let manager = manager
                .with_preflight(Box::new(refuses))
                .with_check(Box::new(refuses));
            manager.adopt(UnixSeconds::new(100)).unwrap();
            let root = manager.roots().config.path.clone();
            let (file, named) = match setting {
                Some(setting) => (root.join(settings::node::FILE), setting),
                None => (root, "configuration"),
            };
            let change = command("refused", replace("server.toml", "max_retries = 7\n"));
            let checked = manager
                .check(&change, true, UnixSeconds::new(200))
                .outcome
                .map(drop);
            let saved = manager.submit(change, UnixSeconds::new(200)).map(drop);
            for answer in [checked, saved] {
                let Err(CommandError::Invalid(invalid)) = answer else {
                    panic!("not a refusal of the configuration: {answer:?}");
                };
                assert_eq!(invalid.file, file, "{words}");
                assert_eq!(invalid.setting.as_deref(), Some(named), "{words}");
                assert_eq!(invalid.problem, words);
                assert_eq!(invalid.line, None);
            }
        }
    }
}
