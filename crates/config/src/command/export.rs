//! The zone of the active revision at its head, for `tadoru zone export` with the server stopped
//! (`09-authoritative-zones/04-zone-files.md`).

use super::updates::ReadFor;
use super::{CommandError, ConfigManager};
use crate::error::ConfigError;
use crate::generation::Generations;

/// Zone `id` of the active revision at its head, as `tadoru zone export` reads it with no server
/// ([`zone_at_head`]).
#[derive(Debug)]
pub struct ZoneAtHead {
    /// The revision that the pointer of the generations names.
    pub revision: u64,
    /// The zone at its head, or `None` where the revision holds no file of it.
    pub zone: Option<zone::Zone>,
    /// The last transaction of the journal that the zone holds, where its journal replayed past
    /// its files. `None` where the files are the head.
    pub replayed_to: Option<u64>,
    /// Why the zone is at its files though it has a journal, where nothing places the files
    /// against the journal (ADR-078). The start serves the files then too.
    pub at_files: Option<String>,
    /// The freeze that stands, where the journal ends in one. A freeze makes a checkpoint first,
    /// so the head of a frozen zone is the zone at the freeze: the files of its revision with the
    /// freeze replayed, which changes no record. An edit of its files in the config root is no
    /// part of it until the thaw.
    pub frozen: Option<zone::journal::Frozen>,
    /// Whether the journal ends in a torn append, whatever the zone serves. The read stops before
    /// it, and nothing here cuts it.
    pub torn: bool,
}

/// Zone `id` of the active revision at its head, with its journal applied, for `tadoru zone
/// export` with no server. `lock` is the lock of the state root, which the caller holds, so no
/// append, no command and no restore lands while this reads. `None` where the state root has
/// adopted nothing.
///
/// It writes nothing, and it makes no file. The ledger is `control.sqlite` read as an immutable
/// file ([`state::ControlStore::open_read_only`]), so a missing database is refused and stays
/// missing, a log that the last run left is refused, and an older schema is refused. The zone is
/// what the next start serves, read as the check of a generation reads it:
///
/// - A command that the last run left unfinished, and a thaw that the running revision commits
///   and its journal does not hold, are decided by the next start, so they are refused here with
///   that advice.
/// - The whole revision is held to its record, as the start holds it, and the snapshot of the
///   start is built from it.
/// - Each journal is replayed onto its zone with no write (`ReadFor::Generation`), and the rules
///   of the set and the checks across the files run on the result, as at the start
///   (`ConfigManager::replay_journals_as`). A zone that the start stops, for its journal or for
///   the set, is refused with the reason.
///
/// Three writes of the start are left out. A torn append is not cut: the read stops before it,
/// and [`ZoneAtHead::torn`] says so. A header cut short is not moved aside. And no head is set.
pub fn zone_at_head(
    roots: &crate::Roots,
    id: &zone::ZoneId,
    lock: &state::Owner,
) -> Result<Option<ZoneAtHead>, CommandError> {
    let _ = lock;
    let state_root = &roots.state.path;
    let generations = Generations::new(state_root);
    let Some(revision) = generations.current().map_err(CommandError::Invalid)? else {
        return Ok(None);
    };
    let store = state::ControlStore::open_read_only(state_root)?;
    let manager = ConfigManager::of_store(roots, generations, store);
    let next_start = |what: String| {
        CommandError::Invalid(ConfigError::invalid(
            &state_root.join(state::control::FILE),
            "commands",
            format!(
                "{what}, which the next start decides, so the zone at its head is not known yet. \
                 Start the server once, then export"
            ),
        ))
    };
    if let Some(command) = manager.control.unfinished()?.first() {
        return Err(next_start(format!(
            "command {} of the last run is {}",
            command.id, command.state
        )));
    }
    if let Some((zone, why)) = manager.waiting_thaw()? {
        return Err(next_start(format!("{why} of zone {zone}")));
    }
    manager.verified_base(revision)?;
    let unserved = manager.snapshot_of(revision)?;
    let (snapshot, replayed) = manager.replay_journals_as(unserved, ReadFor::Generation)?;
    let path = state_root
        .join(crate::zones::DIR)
        .join(id.as_str())
        .join(crate::journal::FILE);
    if let Some((_, reason)) = replayed.stopped.iter().find(|(stopped, _)| stopped == id) {
        return Err(CommandError::Invalid(ConfigError::invalid(
            &path,
            "journal",
            format!(
                "stops the zone, as the start would stop it, so the records of the zone at its \
                 head are not known: {reason}"
            ),
        )));
    }
    let reading = std::fs::read(&path)
        .ok()
        .and_then(|bytes| zone::journal::read(&bytes).ok());
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == id && zone.origin() == zone::Origin::Operator)
        .cloned();
    let replayed_to = replayed
        .replayed
        .iter()
        .any(|(replayed, _)| replayed == id)
        .then(|| {
            reading
                .as_ref()
                .and_then(|reading| reading.transactions.last())
                .map(|(transaction, _)| transaction.sequence)
        })
        .flatten();
    Ok(Some(ZoneAtHead {
        revision,
        zone,
        replayed_to,
        at_files: replayed
            .at_files
            .iter()
            .find(|(at, _)| at == id)
            .map(|(_, reason)| reason.clone()),
        frozen: replayed
            .frozen
            .iter()
            .find(|(frozen, _)| frozen == id)
            .map(|(_, frozen)| *frozen),
        torn: reading
            .as_ref()
            .is_some_and(|reading| matches!(reading.end, zone::journal::End::Short { .. })),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use super::super::tests::roots_of;
    use super::super::updates::tests::{add_host, serving};
    use super::*;

    fn state_of(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("state")
    }

    fn ours() -> zone::ZoneId {
        zone::ZoneId::new("example-test").unwrap()
    }

    fn holds_new(zone: &zone::Zone) -> bool {
        let name = dns_proto::Name::from_text("new.example.test").unwrap();
        zone.holds().any(|record| record.name == name)
    }

    /// `example.test` of [`serving`] with one update applied, which adds `new.example.test`, and
    /// the manager closed, as a server that stopped leaves it. Gives the path of the journal.
    fn updated() -> (tempfile::TempDir, PathBuf) {
        let (dir, manager, _live) = serving();
        let update = super::super::updates::tests::command("u1", add_host());
        manager.submit_update(update, 200).unwrap();
        drop(manager);
        let journal = state_of(&dir)
            .join("zones/example-test")
            .join(crate::journal::FILE);
        (dir, journal)
    }

    /// Zone `id` at its head under the lock of the state root of `dir`, as the command line
    /// reads it with no server.
    fn at_head(
        dir: &tempfile::TempDir,
        id: &zone::ZoneId,
    ) -> Result<Option<ZoneAtHead>, CommandError> {
        let lock = state::Owner::take(&state_of(dir)).unwrap();
        zone_at_head(&roots_of(dir), id, &lock)
    }

    /// With no server, the export is the zone at its head: the update that the journal holds is
    /// in it, and the files of the revision alone do not hold it.
    #[test]
    fn the_export_applies_the_journal() {
        let (dir, _journal) = updated();
        let generations = Generations::new(&state_of(&dir));
        let revision = generations.current().unwrap().unwrap();
        let records = generations
            .directory(revision)
            .join("zones/example-test/records.zone");
        let files = std::fs::read_to_string(records).unwrap();
        assert!(!files.contains("new"), "the files hold the update");
        let head = at_head(&dir, &ours()).unwrap().unwrap();
        assert!(
            holds_new(head.zone.as_ref().unwrap()),
            "the head lacks the update"
        );
        assert_eq!(head.replayed_to, Some(1));
        assert_eq!((head.at_files, head.frozen, head.torn), (None, None, false));
        let absent = zone::ZoneId::new("absent-test").unwrap();
        assert!(at_head(&dir, &absent).unwrap().unwrap().zone.is_none());
    }

    /// A zone that the start stops for its journal is refused with the reason: a journal that is
    /// damaged after its last whole transaction, and a journal that is lost while the ledger
    /// records it in place.
    #[test]
    fn a_zone_stopped_for_its_journal_is_refused() {
        let (dir, journal) = updated();
        let whole = std::fs::read(&journal).unwrap();
        let mut damaged = whole.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 0xff;
        std::fs::write(&journal, &damaged).unwrap();
        let refused = at_head(&dir, &ours()).expect_err("damaged");
        assert!(refused.to_string().contains("stops the zone"), "{refused}");
        assert!(refused.to_string().contains("damaged"), "{refused}");
        std::fs::remove_file(&journal).unwrap();
        let refused = at_head(&dir, &ours()).expect_err("lost");
        assert!(refused.to_string().contains("lost"), "{refused}");
    }

    /// A torn append is not cut: the export stops before it, says so, and leaves the journal as
    /// it was, for the next start to cut.
    #[test]
    fn a_torn_append_is_read_past_and_not_cut() {
        let (dir, journal) = updated();
        let mut torn = std::fs::read(&journal).unwrap();
        torn.extend_from_slice(&[0, 0]);
        std::fs::write(&journal, &torn).unwrap();
        let head = at_head(&dir, &ours()).unwrap().unwrap();
        assert!(head.torn, "the torn append is not named");
        assert!(holds_new(head.zone.as_ref().unwrap()));
        assert_eq!(head.replayed_to, Some(1));
        assert_eq!(
            std::fs::read(&journal).unwrap(),
            torn,
            "the export cut the journal"
        );
    }

    /// A frozen zone exports its head, which is the zone at the freeze, and names the freeze.
    #[test]
    fn a_frozen_zone_exports_the_zone_at_its_freeze() {
        let (dir, manager, _live) = serving();
        let update = super::super::updates::tests::command("u1", add_host());
        manager.submit_update(update, 200).unwrap();
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let super::super::Freeze::Made(frozen) = manager
            .freeze(&ours(), super::super::tests::id("freeze-1"), origin, 300)
            .unwrap()
        else {
            panic!("a freeze is made");
        };
        drop(manager);
        let head = at_head(&dir, &ours()).unwrap().unwrap();
        assert!(holds_new(head.zone.as_ref().unwrap()));
        assert_eq!(head.frozen, Some(frozen));
        assert_eq!(head.replayed_to, Some(frozen.sequence));
    }
}
