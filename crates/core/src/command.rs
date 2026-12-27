//! What a change to the configuration is called, and where it came from.
//!
//! These live here rather than beside the command applier because two crates
//! need them and neither should depend on the other. `config` builds commands
//! and applies them; `state` records them and answers questions about them
//! afterwards. What they share is an identifier, an origin and an outcome, and
//! that is all of it.

use std::fmt;

use crate::Revision;

/// The identifier a submitter chooses, which is what makes a retry safe.
///
/// A submitter that does not hear back retries. A command already recorded
/// under this identifier is not applied again, and the answer is the outcome
/// the first attempt had. Without that, a retry after a timeout applies the
/// change twice, and for a list-shaped setting the entry appears twice.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommandId(String);

impl CommandId {
    /// The longest identifier accepted. A submitter chooses this text, so it is
    /// bounded here rather than trusted.
    pub const MAX_LEN: usize = 128;

    /// Take an identifier, or `None` where it is not one.
    ///
    /// Empty is refused, because an empty identifier makes every command look like a retry of every
    /// other. An identifier is letters, digits and `-`, `_`, `.` and `:`, so a log line that names
    /// it holds no space, no control character and no other text. One suffix is the exception: `#`
    /// followed by digits ends the name of a later attempt of a command ([`CommandId::attempt`]).
    /// So the ledger refuses to record a chosen identifier that holds `#`, and
    /// [`CommandId::is_attempt_of`] is the one place that reads that suffix. This server compares
    /// identifiers and parses nothing else in them.
    pub fn new(text: impl Into<String>) -> Option<Self> {
        let text = text.into();
        if text.len() > Self::MAX_LEN {
            return None;
        }
        let (base, attempt) = match text.split_once('#') {
            Some((base, revision)) => (base, Some(revision)),
            None => (text.as_str(), None),
        };
        let named = |octet: u8| octet.is_ascii_alphanumeric() || b"-_.:".contains(&octet);
        if base.is_empty() || !base.bytes().all(named) {
            return None;
        }
        if let Some(revision) = attempt
            && (revision.is_empty() || !revision.bytes().all(|octet| octet.is_ascii_digit()))
        {
            return None;
        }
        Some(Self(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name of a later attempt of this command, the one that takes `revision`:
    /// `<id>#<revision>`. A revision is given once, so no two attempts share a name. `None` where
    /// the name would pass [`CommandId::MAX_LEN`].
    ///
    /// Only an identifier that the server derives takes attempts, and it is a hash with no `#` in
    /// it, so no name that a submitter chose can be an attempt of another.
    pub fn attempt(&self, revision: Revision) -> Option<Self> {
        Self::new(format!("{}#{revision}", self.0))
    }

    /// Whether this is `base`, or an attempt of `base` that [`CommandId::attempt`] named.
    pub fn is_attempt_of(&self, base: &Self) -> bool {
        match self.0.strip_prefix(base.as_str()) {
            Some("") => true,
            Some(rest) => rest.strip_prefix('#').is_some_and(|digits| {
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
            }),
            None => false,
        }
    }
}

/// What a submitter asks for where the newest attempt of its identifier was refused.
///
/// A row that landed answers with its first answer, and a row that has not settled is joined,
/// whatever this says. Only a refusal can be judged again: it applied nothing, so a new judgment
/// cannot apply a change twice. The lookup runs under the lock of the applier, so a repeat that
/// waited behind an attempt sees how that attempt settled: it gets the answer of one that landed,
/// and with [`Again::Always`] it is judged again behind one that was refused, as a new attempt of
/// its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Again {
    /// The refusal is the answer, as a repeat always got it. Every submitter but two.
    Never,
    /// A new attempt is recorded and judged: an API write sent with no key.
    Always,
    /// A new attempt while fewer than this many attempts of the identifier were refused, and the
    /// newest refusal after that: the reconcile at a start, so an edit that stays refused leaves
    /// a bounded number of rows.
    Below(u32),
}

impl fmt::Display for CommandId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where a change came from.
///
/// Not decoration. It answers the question an operator asks first when something changed
/// unexpectedly, and it is what tells a local edit from one that came from another node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeOrigin {
    /// Through the management API, by this user.
    Api { user: String },
    /// Somebody edited a file, and the watcher noticed.
    Filesystem,
    /// Replicated from another node in the cluster.
    Cluster { node: String },
    /// A dynamic update to this zone. The zone is what the sender named, for the log. The zone
    /// that a command writes is the one its payload names, and nothing checks the two agree.
    DynamicUpdate { zone: String },
    /// The record of an ACME DNS-01 challenge that the server writes into this zone for itself, a
    /// command of its own kind and no update of RFC 2136.
    Acme { zone: String },
    /// A move of the serial of this zone past the serial that its apex served, which the server
    /// writes into its journal for itself: a `SerialMove` of the serial witness.
    Witness { zone: String },
    /// A sweep that removes the records of this zone at their expiry times, which the server
    /// writes into its journal for itself: a `RecordExpiry`.
    Expiry { zone: String },
    /// A sync of the members of this secondary catalog zone, which the server makes from the copy
    /// of the catalog that it serves.
    Catalog { zone: String },
    /// A change of the keys that sign this zone, which the server makes for itself, such as a step of
    /// a key rollover. No request and no command of a person gives it.
    Signing { zone: String },
}

impl ChangeOrigin {
    /// The word stored in the database, which is also what an audit query
    /// filters on.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Api { .. } => "api",
            Self::Filesystem => "filesystem",
            Self::Cluster { .. } => "cluster",
            Self::DynamicUpdate { .. } => "dynamic-update",
            Self::Acme { .. } => "acme",
            Self::Witness { .. } => "witness",
            Self::Expiry { .. } => "expiry",
            Self::Catalog { .. } => "catalog",
            Self::Signing { .. } => "signing",
        }
    }

    /// Who or what inside that origin, or `None` when the origin is the whole
    /// answer. Stored beside the label so the two can be read back together.
    pub fn actor(&self) -> Option<&str> {
        match self {
            Self::Api { user } => Some(user),
            Self::Cluster { node } => Some(node),
            Self::DynamicUpdate { zone }
            | Self::Acme { zone }
            | Self::Witness { zone }
            | Self::Expiry { zone }
            | Self::Catalog { zone }
            | Self::Signing { zone } => Some(zone),
            Self::Filesystem => None,
        }
    }

    /// Rebuild one from what was stored.
    pub fn from_parts(label: &str, actor: Option<&str>) -> Option<Self> {
        match (label, actor) {
            ("api", Some(user)) => Some(Self::Api {
                user: user.to_string(),
            }),
            ("filesystem", _) => Some(Self::Filesystem),
            ("cluster", Some(node)) => Some(Self::Cluster {
                node: node.to_string(),
            }),
            ("dynamic-update", Some(zone)) => Some(Self::DynamicUpdate {
                zone: zone.to_string(),
            }),
            ("acme", Some(zone)) => Some(Self::Acme {
                zone: zone.to_string(),
            }),
            ("witness", Some(zone)) => Some(Self::Witness {
                zone: zone.to_string(),
            }),
            ("expiry", Some(zone)) => Some(Self::Expiry {
                zone: zone.to_string(),
            }),
            ("catalog", Some(zone)) => Some(Self::Catalog {
                zone: zone.to_string(),
            }),
            ("signing", Some(zone)) => Some(Self::Signing {
                zone: zone.to_string(),
            }),
            _ => None,
        }
    }
}

impl fmt::Display for ChangeOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.actor() {
            Some(actor) => write!(f, "{} {actor}", self.label()),
            None => f.write_str(self.label()),
        }
    }
}

/// How far a command got.
///
/// Durable, and read at startup. Applying a command is not one transaction and
/// cannot be: a SQLite transaction, a directory of files and a pointer rename
/// are three durability domains. So each step writes where it got to, and a
/// restart reads that and finishes or discards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandState {
    /// Recorded, with a revision allocated where the command makes one. Nothing staged.
    /// A restart discards it, and the caller retries.
    Received,
    /// The generation is written and verified. A restart activates it, which
    /// is safe to repeat: activating what is already active writes the pointer
    /// the value it already holds.
    Staged,
    /// The pointer names it. Nothing to do.
    Activated,
    /// Recorded with a reason. Nothing to do.
    Failed,
}

impl CommandState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Staged => "staged",
            Self::Activated => "activated",
            Self::Failed => "failed",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "received" => Some(Self::Received),
            "staged" => Some(Self::Staged),
            "activated" => Some(Self::Activated),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    /// Whether a restart has anything left to do about it.
    pub fn needs_recovery(self) -> bool {
        matches!(self, Self::Received | Self::Staged)
    }
}

impl fmt::Display for CommandState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// An attempt is named after its base and its revision, and only such a name is an attempt of
    /// that base.
    #[test]
    fn an_attempt_names_its_base_and_its_revision() {
        let base = CommandId::new("api:0a1b").unwrap();
        let attempt = base.attempt(Revision::new(57)).unwrap();
        assert_eq!(attempt.as_str(), "api:0a1b#57");
        assert!(attempt.is_attempt_of(&base));
        assert!(base.is_attempt_of(&base));
        for other in ["api:0a1bc", "api:0a"] {
            assert!(
                !CommandId::new(other).unwrap().is_attempt_of(&base),
                "{other} reads as an attempt"
            );
        }
        // A suffix that is not `#` and digits is no identifier at all.
        for other in ["api:0a1b#", "api:0a1b#5x", "api:0a1b#57#2", "#57"] {
            assert!(CommandId::new(other).is_none(), "{other}");
        }
        let long = CommandId::new("x".repeat(CommandId::MAX_LEN - 2)).unwrap();
        assert!(long.attempt(Revision::new(7)).is_some());
        assert!(
            long.attempt(Revision::new(70)).is_none(),
            "a name past the limit"
        );
    }

    #[test]
    fn an_identifier_must_say_something() {
        assert!(CommandId::new("").is_none());
        assert!(CommandId::new("a").is_some());
        assert!(CommandId::new("x".repeat(CommandId::MAX_LEN)).is_some());
        assert!(CommandId::new("x".repeat(CommandId::MAX_LEN + 1)).is_none());
    }

    /// An identifier holds letters, digits and `- _.:` alone, with one `#` and digits at its end
    /// for an attempt, so no log line that names one holds a line break or a space. Every form the
    /// server builds passes. Break: the rule of length alone, as it was.
    #[test]
    fn an_identifier_holds_the_marks_of_its_rule_alone() {
        for kept in [
            "api:0a1b2c",
            "update:00ff",
            "records:ab:cd",
            "checkpoint:home-arpa:7:1790000000.000000001:42",
            "zone-freeze:home-arpa:1790000000.000000001",
            "restore:1790000000",
            "write-blocking-3",
            "acme:0a1b#12",
            "a_b.c",
        ] {
            assert!(CommandId::new(kept).is_some(), "{kept}");
        }
        for refused in [
            "hunter2\nINFO forged line",
            "a b",
            "a\tb",
            "a/b",
            "user@host",
            "a\u{7f}b",
            "caf\u{e9}",
            "a#",
            "a##1",
        ] {
            assert!(CommandId::new(refused).is_none(), "{refused:?}");
        }
    }

    /// Every origin survives being stored and read back, which is what an audit
    /// query depends on.
    #[test]
    fn every_origin_goes_to_the_database_and_comes_back() {
        let origins = [
            ChangeOrigin::Api {
                user: "dfisenko".into(),
            },
            ChangeOrigin::Filesystem,
            ChangeOrigin::Cluster {
                node: "node-2".into(),
            },
            ChangeOrigin::DynamicUpdate {
                zone: "example.test".into(),
            },
            ChangeOrigin::Acme {
                zone: "example-net".into(),
            },
            ChangeOrigin::Witness {
                zone: "example-net".into(),
            },
            ChangeOrigin::Expiry {
                zone: "example-net".into(),
            },
            ChangeOrigin::Catalog {
                zone: "catalog-example".into(),
            },
            ChangeOrigin::Signing {
                zone: "example-net".into(),
            },
        ];

        for origin in origins {
            let back = ChangeOrigin::from_parts(origin.label(), origin.actor())
                .unwrap_or_else(|| panic!("{origin} did not come back"));
            assert_eq!(back, origin);
        }
    }

    /// A label this binary does not know is `None` rather than a guess. A row
    /// written by a newer version must not be read as something else.
    #[test]
    fn an_origin_this_binary_does_not_know_is_not_guessed_at() {
        assert!(ChangeOrigin::from_parts("something-new", Some("x")).is_none());
        // The ones that need an actor do not accept a row without one.
        assert!(ChangeOrigin::from_parts("api", None).is_none());
        assert!(ChangeOrigin::from_parts("cluster", None).is_none());
        assert!(ChangeOrigin::from_parts("acme", None).is_none());
        assert!(ChangeOrigin::from_parts("witness", None).is_none());
        assert!(ChangeOrigin::from_parts("expiry", None).is_none());
        assert!(ChangeOrigin::from_parts("catalog", None).is_none());
        assert!(ChangeOrigin::from_parts("signing", None).is_none());
    }

    /// A move of the serial witness is its own origin, with the zone as its actor.
    #[test]
    fn a_move_of_the_serial_witness_names_its_zone() {
        let moved = ChangeOrigin::Witness {
            zone: "example-net".into(),
        };
        assert_eq!(
            (moved.label(), moved.actor()),
            ("witness", Some("example-net"))
        );
        assert_eq!(moved.to_string(), "witness example-net");
    }

    /// A sweep of expiry times is its own origin, with the zone as its actor.
    #[test]
    fn a_sweep_of_expiry_times_names_its_zone() {
        let swept = ChangeOrigin::Expiry {
            zone: "example-net".into(),
        };
        assert_eq!(
            (swept.label(), swept.actor()),
            ("expiry", Some("example-net"))
        );
        assert_eq!(swept.to_string(), "expiry example-net");
    }

    /// A sync of a secondary catalog zone is its own origin, with the catalog as its actor.
    #[test]
    fn a_sync_of_a_catalog_names_its_catalog() {
        let synced = ChangeOrigin::Catalog {
            zone: "catalog-example".into(),
        };
        assert_eq!(
            (synced.label(), synced.actor()),
            ("catalog", Some("catalog-example"))
        );
        assert_eq!(synced.to_string(), "catalog catalog-example");
    }

    /// The record of an ACME challenge is its own origin, apart from an update, so the audit and
    /// the ledger tell the two apart.
    #[test]
    fn an_acme_record_is_not_a_dynamic_update() {
        let acme = ChangeOrigin::Acme {
            zone: "example-net".into(),
        };
        assert_eq!((acme.label(), acme.actor()), ("acme", Some("example-net")));
        assert_ne!(acme.label(), "dynamic-update");
        assert_eq!(acme.to_string(), "acme example-net");
    }

    #[test]
    fn every_state_goes_to_the_database_and_comes_back() {
        for state in [
            CommandState::Received,
            CommandState::Staged,
            CommandState::Activated,
            CommandState::Failed,
        ] {
            assert_eq!(CommandState::from_label(state.label()), Some(state));
        }
        assert!(CommandState::from_label("halfway").is_none());
    }

    /// The two states a restart has to act on, and the two it does not.
    #[test]
    fn only_the_unfinished_states_need_recovery() {
        assert!(CommandState::Received.needs_recovery());
        assert!(CommandState::Staged.needs_recovery());
        assert!(!CommandState::Activated.needs_recovery());
        assert!(!CommandState::Failed.needs_recovery());
    }
}
