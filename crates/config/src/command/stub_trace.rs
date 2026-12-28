//! The trace of a journal of a primary zone under the id of a stub zone. A stub reads no journal,
//! so nothing says what a journal under its id holds, and a stub with any trace of one takes no
//! change of its files from any writer: the `PATCH` of its settings, a hand edit, a rollback or a
//! restore. Its deletion always passes. Every writer reads the trace here, so each one meets the
//! same sources.

use super::ConfigManager;
use super::zone_files::freeze::Held;
use crate::command::ZonesHandle;

/// What the look for a trace of a journal under an id found: a trace, or a look that failed, each
/// in the words of the look. A look that failed counts as a trace for every writer, so each fails
/// safe; a convert tells the two apart, because the way out of each differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Trace {
    /// A source of a trace is there.
    Found(String),
    /// A source could not be looked at, such as a ledger that does not read, so nothing says.
    Failed(String),
    /// History of a journal that nothing ties to a zone, which counts under every id alike, so no
    /// other id is free of it.
    Untied(String),
}

impl Trace {
    /// The words of the look.
    pub(super) fn words(&self) -> &str {
        match self {
            Self::Found(words) | Self::Failed(words) | Self::Untied(words) => words,
        }
    }
}

impl ZonesHandle<'_> {
    /// Whether the id `id` holds a trace of a journal, for the read of one zone: the look of
    /// [`ConfigManager::journal_trace`], which every writer meets, and a look that fails counts as
    /// a trace. It takes no lock of the applier, so a change can land between it and a write, and
    /// the writer looks again under its lock.
    pub fn holds_journal_trace(self, id: &zone::ZoneId) -> bool {
        self.manager.journal_trace(id).is_some()
    }
}

impl ConfigManager {
    /// The first trace of a journal under the id `id`, or `None` where there is none:
    ///
    /// 1. a freeze state that is not free;
    /// 2. a file in its place in the state root, whatever it holds;
    /// 3. a row of `journals` that names the zone;
    /// 4. a statement of its freeze state, read from its own table, so a statement whose command
    ///    row is gone counts too;
    /// 5. history of a journal that the ledger holds with no row of `journals` that names a zone
    ///    ([`state::ControlStore::unmatched_journals`]): tied to this zone, or tied to no zone,
    ///    where it is no row from before migration 5. The header of a journal file of the state
    ///    root ties a journal to its zone too.
    ///
    /// A look that fails is a trace, [`Trace::Failed`], so the check fails safe.
    pub(super) fn journal_trace(&self, id: &zone::ZoneId) -> Option<Trace> {
        let found = |words: &str| Some(Trace::Found(words.to_string()));
        match self.files_held(id) {
            Held::Free => {}
            Held::Frozen(_) | Held::Stopped(_) => return found("a journal that ends in a freeze"),
            Held::Unread(why) => return found(&format!("a journal that is not read yet: {why}")),
            Held::Doubted(why) => return found(&format!("a freeze state in doubt: {why}")),
        }
        match std::fs::symlink_metadata(self.journal_path(id)) {
            Ok(_) => return found("a journal file in the state root"),
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                let words = format!("a journal file that cannot be looked at: {error}");
                return Some(Trace::Failed(words));
            }
            Err(_) => {}
        }
        let unread = |error: state::StoreError| {
            Some(Trace::Failed(format!(
                "a ledger that cannot be read: {error}"
            )))
        };
        match self.control.journals_of(id.as_str(), &[]) {
            Ok(journals)
                if journals
                    .iter()
                    .any(|journal| journal.row.zone.as_deref() == Some(id.as_str())) =>
            {
                return found("a journal that the ledger records");
            }
            Ok(_) => {}
            Err(error) => return unread(error),
        }
        match self.control.holds_freeze_statement(id.as_str()) {
            Ok(true) => return found("a statement of its freeze state"),
            Ok(false) => {}
            Err(error) => return unread(error),
        }
        self.unmatched_trace(id)
    }

    /// The fifth source of [`ConfigManager::journal_trace`]: history of a journal that the ledger
    /// holds with no row that names its zone. A journal tied to this zone is a trace. One tied to
    /// another zone alone is not, so a statement over a journal that a restore kept with an older
    /// ledger refuses no other stub. A journal with many places is read whole, so a tie past its
    /// last places counts. One that no row ties is read in the headers of the journal files of the
    /// state root, before the rule of a row from before migration 5, so a header that names this
    /// zone is a trace and one that names another zone is none. One that nothing ties counts for
    /// every stub, unless its row is one from before migration 5, which counts for none: a known
    /// gap of the rule of a stub with a trace, which the first write to the journal closes.
    fn unmatched_trace(&self, id: &zone::ZoneId) -> Option<Trace> {
        let unmatched = match self.control.unmatched_journals(id.as_str()) {
            Ok(unmatched) => unmatched,
            Err(error) => {
                return Some(Trace::Failed(format!(
                    "a ledger that cannot be read: {error}"
                )));
            }
        };
        let tied_here = |journal: &[u8; 16]| {
            format!(
                "history of journal {} that the ledger holds with no row of that journal",
                hex(journal)
            )
        };
        if let Some(journal) = unmatched.iter().find(|journal| journal.this_zone) {
            return Some(Trace::Found(tied_here(&journal.journal)));
        }
        let untied: Vec<&state::UnmatchedJournal> =
            unmatched.iter().filter(|journal| !journal.tied).collect();
        if untied.is_empty() {
            return None;
        }
        let headers = match self
            .journal_headers()
            .map_err(|refused| refused.into_config("zones"))
        {
            Ok(headers) => headers,
            Err(error) => {
                return Some(Trace::Failed(format!(
                    "a ledger that holds history of a journal with no zone, and journal files that \
                     cannot be listed: {error}"
                )));
            }
        };
        for journal in untied {
            match headers.get(&journal.journal) {
                Some(zone) if zone == id => return Some(Trace::Found(tied_here(&journal.journal))),
                Some(_) => {}
                None if journal.legacy => {}
                None => {
                    return Some(Trace::Untied(format!(
                        "a ledger that holds history of journal {} and no zone for it",
                        hex(&journal.journal)
                    )));
                }
            }
        }
        None
    }

    /// The zone of each journal file of the state root, by the id in its header, read through held
    /// directories: no link is followed, a pipe is not waited on, and only a regular file is read,
    /// its header alone. A file that is not one, or whose header does not read, names nothing, and
    /// so does a directory whose name is no zone id. A directory of zones that is not there holds
    /// none.
    fn journal_headers(
        &self,
    ) -> Result<std::collections::BTreeMap<[u8; 16], zone::ZoneId>, crate::walk::Refused> {
        let mut headers = std::collections::BTreeMap::new();
        let top = crate::walk::Directory::root(&self.roots.state.path)?;
        let zones = match top.open(std::ffi::OsStr::new(crate::ZONES_DIR)) {
            Ok(zones) => zones,
            Err(crate::walk::Refused::Missing(_)) => return Ok(headers),
            Err(refused) => return Err(refused),
        };
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        for name in zones.names()? {
            let name = name?;
            let Some(id) = name.to_str().and_then(|name| zone::ZoneId::new(name).ok()) else {
                continue;
            };
            let journal = zone_store::journal::held::Name::Journal;
            let Ok(Some(held)) = zone_store::journal::held::reader(&zones_dir, &id, journal) else {
                continue;
            };
            let file = held.into_file();
            let mut bounded = std::io::Read::take(file, zone::journal::Header::OCTETS as u64);
            if let Ok(header) = zone::journal::Header::read_from(&mut bounded) {
                headers.insert(header.id.octets(), header.zone);
            }
        }
        Ok(headers)
    }
}

/// The words of the refusal of a change of the stub `id`, which holds `trace` of a journal of a
/// primary zone under its id. A thaw takes no stub, so the way out is its deletion,
/// which keeps the journal, and the zone made again.
pub(super) fn stub_with_journal(id: &zone::ZoneId, trace: &str) -> String {
    format!(
        "zone {id}: this stub holds the journal of a primary zone; delete the stub first, then \
         make the zone again (found: {trace}). {}",
        made_again()
    )
}

/// What a stub made again under the id of a journal takes.
pub(super) fn made_again() -> &'static str {
    "A stub made again under this id holds the same journal, so it takes its settings when it is \
     made and no change of them after, until that journal is deleted, which this build cannot do \
     yet"
}

/// A journal id in hexadecimal.
pub(super) fn hex(journal: &[u8; 16]) -> String {
    journal.iter().map(|octet| format!("{octet:02x}")).collect()
}
