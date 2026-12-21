//! What a command changes: the payload of one command, as it was asked for.

use std::path::PathBuf;

#[cfg(doc)]
use super::ConfigManager;

/// What a command changes.
///
/// A change, not a file, except `ZoneUpdate`, which changes the records of a zone through its
/// journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// Change one setting and leave the rest of the file exactly as it is.
    ///
    /// This is what the API and the command line send for a single value, and it
    /// goes through `toml_edit`, so the comments and the layout somebody wrote
    /// survive a program changing one number. Replacing
    /// the file with a serialized struct would lose them, and the comments are
    /// the reason to open the file at all.
    ///
    /// `value` is TOML text, not a string: `3`, `true`, `["1.1.1.1"]`. What a
    /// setting holds is the file's business, so this carries the value the way
    /// the file spells it rather than a type this enum would have to enumerate.
    Set {
        path: PathBuf,
        /// The setting's name, as it appears in the file.
        setting: String,
        /// The value, as TOML text.
        value: String,
    },
    /// Take one setting out of a file, so its default applies, and leave the rest of the file
    /// exactly as it is: the comment lines above the setting stay where they were. A file that
    /// does not hold the setting stays as it is, so the change is the configuration that runs.
    ///
    /// The `null` of a `PATCH` body (RFC 7396 section 2), and a change like any other: it goes
    /// through the command write path as a [`Payload::Set`] does, and can be a member of a batch.
    Unset {
        path: PathBuf,
        /// The setting's name, as it appears in the file.
        setting: String,
    },
    /// Replace one file with this content, which is what a hand edit produces:
    /// a person editing a file has already made the whole content, and there is
    /// no smaller change to describe.
    ReplaceFile { path: PathBuf, content: String },
    /// Add a file the configuration did not have. A zone, mostly.
    ///
    /// No scope here. It comes from the name, the same way it does when a file
    /// set is read back, so a file cannot be local in the generation that
    /// created it and shared in the next one. Found by review.
    CreateFile { path: PathBuf, content: String },
    /// [`Payload::ReplaceFile`] with bytes that need not be text: the watcher's edit of a list file
    /// that is not UTF-8, where a `path` source names it. It replaces a file that the
    /// set holds, and refuses a path that the set does not hold, whatever its name.
    ReplaceBytes { path: PathBuf, content: Vec<u8> },
    /// [`Payload::CreateFile`] with bytes that need not be text, for the same file added by hand.
    CreateBytes { path: PathBuf, content: Vec<u8> },
    /// Remove one, which becomes a `deletions` entry in the generation.
    DeleteFile { path: PathBuf },
    /// Several changes that become one revision, all or none. This is what
    /// makes "add a zone" one revision rather than two: a `zone.toml` and a
    /// `records.zone` appear together or not at all.
    Batch(Vec<Payload>),
    /// Restore the content of an earlier revision, as a new revision.
    Rollback { to: tadoru_core::Revision },
    /// Write the zone at `head` of its journal into its `records.zone`, and make `head` both the
    /// base and the head of the zone. [`crate::ZonesHandle::checkpoint`] makes it, and the
    /// applier builds the file from the journal under its lock.
    Checkpoint {
        zone: zone::ZoneId,
        head: crate::generation::JournalMark,
    },
    /// Thaw frozen zone `zone` with the files of its directory in the config root:
    /// `files` changes them, each a `CreateFile`, a
    /// `ReplaceFile` or a `DeleteFile` under `zones/<zone>/`, and the generation commits `thaw`, which
    /// the applier appends to the journal after the flip. [`crate::ZonesHandle::thaw`] makes it.
    Thaw {
        zone: zone::ZoneId,
        files: Vec<Payload>,
        thaw: crate::generation::ThawRecord,
    },
    /// Take the config root as it stands, unchanged.
    ///
    /// How the first generation comes to exist. Nothing else can make one: a
    /// generation is built by changing the one before it, and on a first boot
    /// there is none to change. Without this the store stays empty for ever and
    /// the watcher has nothing to compare against, which is what running the
    /// server showed.
    ///
    /// It goes through the command path like everything else, so the audit log
    /// says where the configuration came from rather than it appearing from
    /// nowhere.
    Adopt,
    /// Change the records of one zone with an RFC 2136 update. It appends one transaction to the
    /// journal of the zone and makes no generation and no revision, so it goes
    /// through [`crate::ZonesHandle::submit_update`] and no other entry point.
    ZoneUpdate {
        zone: zone::ZoneId,
        update: dns_proto::Update<'static>,
        /// The sender of the query, as the policy of the query path read it: the client, the way it
        /// came and the key that signed. The command applier holds the update to the policy again,
        /// under its lock, with this sender whole.
        sender: zone::Sender,
        /// The transport the update came over, which the policy reads too: UDP needs a rule that
        /// takes it, and DNS over HTTPS is refused.
        transport: tadoru_core::Transport,
    },
    /// Add or remove the record of an ACME DNS-01 challenge: a command of its own kind, which no
    /// update policy reads, and which [`crate::ZonesHandle::submit_acme_record`] alone takes.
    /// It writes the journal of its zone, as an update does, and makes no revision.
    AcmeRecord(crate::command::journal::acme::AcmeRecord),
    /// Change the records of one zone through the API: the desired-state edit. It writes the
    /// journal of its zone, as an update does, makes no revision, and goes through
    /// `submit_record_change` alone.
    RecordChange(crate::command::journal::record_change::RecordChange),
    /// Move the serial of zone `zone` past the serial that its apex served, as the serve gate
    /// asks: the eighth writer of a journal. The target, the plan and the candidate are
    /// decided under the lock of the applier, so a queued move never writes a stale plan. It goes
    /// through `submit_serial_move` alone, and makes no revision.
    SerialMove { zone: zone::ZoneId },
    /// Remove the records of zone `zone` whose expiry time is at or before `through`, `removed`
    /// of them, as the expiry sweep decided under the lock of the applier. It
    /// goes through `submit_record_expiry` alone, and makes no revision.
    RecordExpiry {
        zone: zone::ZoneId,
        through: zone::Expiry,
        removed: u32,
    },
    /// Change the kind of a zone between a primary and a stub, or the source of a stub, in one
    /// revision that keeps its apex, and move it to a new id where one is named. The applier builds
    /// the files from the running revision under its lock (`ConfigManager::convert_step`).
    ConvertZone(crate::command::convert::ConvertZone),
    /// Bring the members of the secondary catalog zone `catalog` to the copy of it that the
    /// applier holds, in one revision. `release` passes a plan that waits, where its digest is the
    /// one named. The applier plans and builds the files of the members under its lock, and the
    /// sync goes through `ZonesHandle::submit_catalog_sync` alone.
    CatalogSync {
        catalog: zone::ZoneId,
        release: Option<zone::catalog::PlanDigest>,
    },
}

/// Why the way of `sender` does not agree with `transport`, the transport of its payload, or `None`
/// where it does: UDP and a relayed datagram over UDP alone, and a stream over every other
/// transport. One value builds both on the query path, so a disagreement is a defect, and the
/// check of the applier refuses it before the rules, which would read the wrong way.
pub(crate) fn way_disagrees(
    sender: &zone::Sender,
    transport: tadoru_core::Transport,
) -> Option<String> {
    let datagram = transport == tadoru_core::Transport::Udp;
    let agrees = match sender.way() {
        zone::Transport::Udp | zone::Transport::Relayed => datagram,
        zone::Transport::Stream => !datagram,
    };
    (!agrees).then(|| {
        format!(
            "the way of the sender, {:?}, does not agree with the transport {}",
            sender.way(),
            transport.label()
        )
    })
}
