//! Which part of the configuration a file of a revision belongs to, for a reader of the history who can
//! view some parts alone. The write path asks the same table for a change (`command/touched.rs`), with
//! the level of a change in the place of `view`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use dns_proto::Name;
use settings::zones::{Placement, placement_of};
use tadoru_core::Revision;
use tadoru_core::rights::{Level, Section, Touched};
use zone::ZoneId;

use super::ConfigManager;
use super::touched::{Lists, Side, meta_of};

/// The sections that own a file of the configuration. Who views each of them views the whole history,
/// and such a view is what a file asks for that belongs to no part.
pub const WITH_FILES: [Section; 5] = [
    Section::Zones,
    Section::Blocking,
    Section::Clients,
    Section::Resolver,
    Section::Node,
];

/// Whether whoever has the word `authority` can view each part of the configuration that has a file, so
/// no refusal has to be kept from them.
pub fn views_every_file(authority: &tadoru_core::rights::Authority) -> bool {
    let mut parts = WITH_FILES.into_iter();
    parts.all(|section| authority.allows(&Touched::Section(section, Level::View)))
}

/// How many old revisions an answer holds at once, beside the kept ones. A page of the history walks
/// from a revision to the one that it was made from, and a record can name each file of a thousand zones.
const HELD: usize = 2;

/// The section that the file at `path`, relative to the configuration root, belongs to by its name
/// alone. `None` for a file of a zone, and for one that only a `blocking.toml` can explain.
pub fn section_of(path: &Path) -> Option<Section> {
    match path.to_str() {
        Some(settings::server::FILE) => Some(Section::Resolver),
        Some(settings::node::FILE) => Some(Section::Node),
        Some(settings::blocking::FILE) => Some(Section::Blocking),
        Some(settings::clients::FILE) => Some(Section::Clients),
        _ => settings::is_list_file(path).then_some(Section::Blocking),
    }
}

/// Which revision a file is compared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Before {
    /// The one that the revision was made from, as the ledger holds it.
    Parent,
    /// This one.
    Revision(Revision),
}

/// The name of a zone in one revision.
enum Named {
    /// The revision holds no such zone.
    Absent,
    Known(Name<'static>),
    /// Nobody can tell it any more: the record of the revision does not read, or its `zone.toml` went and
    /// no kept revision holds the same one.
    Unknown,
}

/// The revisions that one answer reads.
pub struct Parts<'m> {
    manager: &'m ConfigManager,
    /// The old ones that it read last, at most [`HELD`].
    old: BTreeMap<Revision, Option<Side<'static>>>,
    /// The revisions whose files are there, once a file needed one of them. The server keeps about ten.
    kept: Option<BTreeMap<Revision, Side<'static>>>,
    /// The name that each `zone.toml` gives, by its path and its digest, so an old revision has the name
    /// that a kept one gives with the same file, and each answer is the same on every page.
    names: BTreeMap<(PathBuf, [u8; 32]), Option<Name<'static>>>,
    /// The list files that each `blocking.toml` names, by its digest.
    lists: BTreeMap<[u8; 32], Option<Lists>>,
}

impl<'m> Parts<'m> {
    /// Nothing read yet, of the revisions of `manager`.
    pub fn of(manager: &'m ConfigManager) -> Self {
        Self {
            manager,
            old: BTreeMap::new(),
            kept: None,
            names: BTreeMap::new(),
            lists: BTreeMap::new(),
        }
    }

    /// What a reader must view for the file at `path`, which differs between `before` and `after`. For a
    /// file of a zone, it is the zone by the name of each of the two revisions, because a change of the
    /// name shows both. Where nobody can tell a name any more, it is every zone. For a file that
    /// belongs to no part, it is each part.
    pub fn needed(&mut self, path: &Path, before: Before, after: Revision) -> Vec<Touched> {
        let part = |section| Touched::Section(section, Level::View);
        if let Ok(Placement::Part(id, _)) = placement_of(path) {
            return self.zone_needed(&id, before, after);
        }
        let own = section_of(path).or_else(|| {
            let mut both = self.both(before, after).into_iter();
            let list = both.any(|revision| self.names_list(revision, path));
            list.then_some(Section::Blocking)
        });
        match own {
            Some(section) => vec![part(section)],
            None => WITH_FILES.map(part).to_vec(),
        }
    }

    /// What a reader must view for the zones that `revision` thawed, though no file of them has to
    /// differ.
    pub fn needed_for_thaws(&mut self, revision: Revision) -> Vec<Touched> {
        let ids = match self.side(revision) {
            Some(side) => side.thawed(),
            None => return vec![Touched::Section(Section::Zones, Level::View)],
        };
        ids.iter()
            .flat_map(|id| self.zone_needed(id, Before::Parent, revision))
            .collect()
    }

    /// Each file that differs between `revision` and the one that it was made from. `None` where one of
    /// the two records does not read.
    pub fn changed(&mut self, revision: Revision) -> Option<Vec<PathBuf>> {
        let after = self.side(revision)?.digests().clone();
        let before = match self.side(revision)?.parent() {
            Some(parent) => self.side(parent)?.digests().clone(),
            None => BTreeMap::new(),
        };
        let paths: std::collections::BTreeSet<&PathBuf> =
            before.keys().chain(after.keys()).collect();
        let differs = |path: &&&PathBuf| before.get(**path) != after.get(**path);
        Some(
            paths
                .iter()
                .filter(differs)
                .map(|path| (*path).clone())
                .collect(),
        )
    }

    /// `after`, and the revision that it is compared with, where there is one. `after` comes first,
    /// because it is the newer one and tells more.
    fn both(&mut self, before: Before, after: Revision) -> Vec<Revision> {
        let before = match before {
            Before::Revision(before) => Some(before),
            Before::Parent => self.side(after).and_then(Side::parent),
        };
        [Some(after), before].into_iter().flatten().collect()
    }

    fn zone_needed(&mut self, id: &ZoneId, before: Before, after: Revision) -> Vec<Touched> {
        let every = Touched::Section(Section::Zones, Level::View);
        let mut out = Vec::new();
        for revision in self.both(before, after) {
            match self.name_in(revision, id) {
                Named::Absent => {}
                Named::Known(name) => out.push(Touched::Zone(name, Level::View)),
                Named::Unknown => out.push(every.clone()),
            }
        }
        if out.is_empty() {
            out.push(every);
        }
        out
    }

    /// The revisions whose files are there.
    fn kept(&mut self) -> &BTreeMap<Revision, Side<'static>> {
        let manager = self.manager;
        self.kept.get_or_insert_with(|| {
            let revisions = manager.kept().unwrap_or_default();
            let read = |revision| Some((revision, manager.recorded_side(revision)?));
            revisions.into_iter().filter_map(read).collect()
        })
    }

    fn side(&mut self, revision: Revision) -> Option<&Side<'static>> {
        if self.kept().contains_key(&revision) {
            return self.kept().get(&revision);
        }
        // The page goes from the newest one to the oldest.
        while self.old.len() >= HELD && !self.old.contains_key(&revision) {
            self.old.pop_last();
        }
        let manager = self.manager;
        self.old
            .entry(revision)
            .or_insert_with(|| manager.recorded_side(revision))
            .as_ref()
    }

    fn name_in(&mut self, revision: Revision, id: &ZoneId) -> Named {
        let meta = meta_of(id);
        let Some(side) = self.side(revision) else {
            return Named::Unknown;
        };
        let Some(digest) = side.digest(&meta).copied() else {
            return Named::Absent;
        };
        let key = (meta, digest);
        if !self.names.contains_key(&key) {
            let same = |side: &&Side<'static>| side.digest(&key.0) == Some(&digest);
            let mut held = self.kept().values().rev().filter(same);
            let name = held.find_map(|side| side.apex(id)?.ok());
            self.names.insert(key.clone(), name);
        }
        match self.names.get(&key) {
            Some(Some(name)) => Named::Known(name.clone()),
            _ => Named::Unknown,
        }
    }

    /// Whether a source of the block lists of `revision` reads the file at `path`.
    fn names_list(&mut self, revision: Revision, path: &Path) -> bool {
        let file = Path::new(settings::blocking::FILE);
        let Some(digest) = self
            .side(revision)
            .and_then(|side| side.digest(file))
            .copied()
        else {
            return false;
        };
        if !self.lists.contains_key(&digest) {
            let same = |side: &&Side<'static>| side.digest(file) == Some(&digest);
            let held = self.kept().values().rev().filter(same);
            let lists = held.map(|side| Lists::of(&[side])).find(Lists::read);
            self.lists.insert(digest, lists);
        }
        let lists = self.lists.get(&digest).and_then(Option::as_ref);
        lists.is_some_and(|lists| lists.hold(path))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "parts_tests.rs"]
mod tests;
