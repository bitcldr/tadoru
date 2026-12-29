//! The crash images of the ops that the recorder saw: each tree that a cut of the power can leave.
//!
//! The model holds the inodes apart from their names: the bytes of a file, or the entries of a
//! folder. These rules say what is on the disk at a cut:
//!
//! - A write or a cut of a file is on the disk once the first sync of that file after it ended
//!   well. Where that first sync failed, the op stays in doubt for good, since after a failed sync
//!   the state of its pages is not known and a later sync can report nothing of them.
//! - A new name, a removed name and a rename in one folder are on the disk once a sync of that
//!   folder after them ended well, as a journal writes the entries of a folder as they stand. A
//!   failed sync of the folder leaves them in doubt until then.
//! - A rename in one folder is whole: the old name or the new one.
//! - A rename across two folders has two halves: the new name, which the sync of its new folder
//!   puts on the disk, and the loss of the old name, which the sync of its old folder does. Before
//!   both syncs, either half can reach the disk without the other, so the file can lose both names.
//! - Each name of one file names one inode, in the model as on the disk. A rename from one of its
//!   names to another does nothing, as rename(2) says, so the recorder records no rename for it.
//! - An `fallocate` with `FALLOC_FL_KEEP_SIZE` changes no byte that a read sees.
//!
//! Each op that is not on the disk at the cut takes one choice. A name op is kept or lost. A write
//! is kept, lost, a prefix of it, the write with one sector of 4 KiB lost, or its size alone. A
//! write in doubt keeps or loses each page of 4 KiB, or keeps its size alone. A cut point is any
//! place between two ops.
//!
//! The sets of choices at a cut: every set of choices where they number at most `FULL_PRODUCT`.
//! Else all kept, all lost, each choice of one op with the rest kept and with the rest lost, each
//! pair of short choices of two writes, and every set of kept and lost where at most
//! `PRODUCT_AT_MOST` ops are open. A write of up to `EVERY_PREFIX` bytes gives every prefix. A
//! longer one gives 1, the half, the length less one, `SAMPLED` lengths more, and each boundary of
//! 4 KiB in it, so a long write is covered by samples alone. A write in doubt gives every set of its
//! pages up to `EVERY_PAGES` pages, and past that each page kept alone, each page lost alone, and
//! every other page. Past `EVERY_EDGE` sectors or pages, the boundaries, the lost sectors and the
//! pages alone are those of the first `EDGES` and the last `EDGES` of the write.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::sync::Arc;

/// The id of an inode of the model. The root of the recorder is 0.
pub(crate) type Id = usize;

/// A write of at most this many bytes gives every prefix.
pub(crate) const EVERY_PREFIX: usize = 4096;

/// The lengths of a longer write that are sampled past the fixed ones.
const SAMPLED: usize = 16;

/// The most open ops for which every set of kept and lost is built.
const PRODUCT_AT_MOST: usize = 8;

/// A write in doubt of at most this many pages gives every set of pages.
const EVERY_PAGES: usize = 8;

/// The most sets of choices at one cut for which every set is built.
const FULL_PRODUCT: usize = 4096;

/// The size of a sector, and of a page.
pub(crate) const SECTOR: u64 = 4096;

/// A write that meets at most this many sectors or pages gives each one. A longer one gives the
/// first `EDGES` and the last `EDGES`.
const EVERY_EDGE: usize = 64;

/// The sectors or pages taken from the start and from the end of a longer write.
const EDGES: usize = 8;

/// The bytes of a file. The model and the images of one cut share them, so an image of a large file that
/// its cut did not touch copies no byte, and two such images compare at once.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Bytes(Arc<Vec<u8>>);

impl From<Vec<u8>> for Bytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(Arc::new(bytes))
    }
}

impl std::ops::Deref for Bytes {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl Ord for Bytes {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match Arc::ptr_eq(&self.0, &other.0) {
            true => std::cmp::Ordering::Equal,
            false => self.0.cmp(&other.0),
        }
    }
}

impl PartialOrd for Bytes {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Node {
    File(Bytes),
    Folder(BTreeMap<String, Id>),
}

/// The inodes of a tree.
#[derive(Clone, Debug)]
pub(crate) struct Model {
    nodes: BTreeMap<Id, Node>,
    next: Id,
}

/// One op that the recorder saw, in the terms of the model.
#[derive(Clone, Debug)]
pub(crate) enum Event {
    MakeFolder {
        parent: Id,
        name: String,
        id: Id,
    },
    Create {
        parent: Id,
        name: String,
        id: Id,
    },
    Rename {
        from: Id,
        from_name: String,
        to: Id,
        to_name: String,
    },
    Link {
        from: Id,
        from_name: String,
        to: Id,
        to_name: String,
    },
    Unlink {
        parent: Id,
        name: String,
    },
    RemoveFolder {
        parent: Id,
        name: String,
    },
    Write {
        id: Id,
        at: u64,
        bytes: Vec<u8>,
    },
    Cut {
        id: Id,
        len: u64,
    },
    Sync {
        id: Id,
        ok: bool,
    },
    /// A sync of the whole file system, which puts each folder on the disk.
    SyncAll {
        ok: bool,
    },
    Commit(String),
    /// An op that changes nothing that a cut keeps: an open, an `fallocate`, an op that failed.
    Seen,
}

/// What a cut left of one op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    Kept,
    Lost,
    Prefix(usize),
    /// The sector of the file at this offset keeps its old bytes.
    LostSector(u64),
    /// The file grows to the end of the write, and keeps its old bytes or zeros.
    SizeAlone,
    /// Each page of 4 KiB of the write, from the first, kept or lost.
    Pages(Vec<bool>),
    /// The two halves of a rename across two folders.
    Halves {
        new_name: bool,
        old_name_gone: bool,
    },
}

/// An entry of a tree as a reader sees it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Entry {
    Folder,
    File(Bytes),
}

/// A tree that a cut of the power can leave.
#[derive(Clone, Debug)]
pub(crate) struct Image {
    /// The ops before the cut.
    pub(crate) cut: usize,
    said: String,
    tree: BTreeMap<String, Entry>,
    /// The inode of each file, so each name of one file stays one file.
    inodes: BTreeMap<String, Id>,
    commits: Vec<String>,
}

impl Image {
    /// The bytes of the file at `path`, below the base of the recorder.
    pub(crate) fn file(&self, path: &str) -> Option<&[u8]> {
        match self.tree.get(path) {
            Some(Entry::File(bytes)) => Some(bytes),
            _ => None,
        }
    }

    pub(crate) fn is_folder(&self, path: &str) -> bool {
        matches!(self.tree.get(path), Some(Entry::Folder))
    }

    /// The names in the folder at `path`, `""` for the base.
    pub(crate) fn names(&self, path: &str) -> Vec<&str> {
        let start = match path.is_empty() {
            true => String::new(),
            false => format!("{path}/"),
        };
        self.tree
            .keys()
            .filter_map(|key| key.strip_prefix(&start))
            .filter(|rest| !rest.is_empty() && !rest.contains('/'))
            .collect()
    }

    pub(crate) const fn tree(&self) -> &BTreeMap<String, Entry> {
        &self.tree
    }

    /// Whether the files at `one` and `two` are one file with two names.
    pub(crate) fn same_file(&self, one: &str, two: &str) -> bool {
        match (self.inodes.get(one), self.inodes.get(two)) {
            (Some(one), Some(two)) => one == two,
            _ => false,
        }
    }

    /// What a start of the log can tell of this image: each path, its bytes, and its inode, so each
    /// name of one file. No start and no job after it reads a `.new` of the store: it takes the name
    /// and the blocks of the file, then deletes it, leaves it, or cuts it to nothing before a write.
    /// So a `.new` counts by its blocks alone.
    pub(crate) fn as_a_start_reads(&self) -> Vec<(String, Entry, Option<Id>)> {
        let page = usize::try_from(SECTOR).unwrap();
        self.tree
            .iter()
            .map(|(path, entry)| {
                let entry = match entry {
                    Entry::File(bytes)
                        if path.starts_with("telemetry/") && path.ends_with(".new") =>
                    {
                        Entry::File(vec![0; bytes.len().div_ceil(page)].into())
                    }
                    entry => entry.clone(),
                };
                (path.clone(), entry, self.inodes.get(path).copied())
            })
            .collect()
    }

    /// The commits of the part before the cut. Each one, and none, is a state of the part that
    /// can stand beside the files.
    pub(crate) fn commits(&self) -> &[String] {
        &self.commits
    }

    /// The cut and each choice that is not kept, for the message of an assert.
    pub(crate) fn describe(&self) -> &str {
        &self.said
    }

    /// Make the tree in `dir`, which is empty: each folder 0700, and each further name of a file a
    /// hard link to its first.
    pub(crate) fn write_to(&self, dir: &Path) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let mut first: BTreeMap<Id, &str> = BTreeMap::new();
        for (path, entry) in &self.tree {
            let at = dir.join(path);
            match (entry, self.inodes.get(path).and_then(|id| first.get(id))) {
                (Entry::Folder, _) => {
                    std::fs::create_dir(&at)?;
                    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700))?;
                }
                (Entry::File(_), Some(linked)) => std::fs::hard_link(dir.join(linked), &at)?,
                (Entry::File(bytes), None) => {
                    std::fs::write(&at, bytes.as_slice())?;
                    if let Some(id) = self.inodes.get(path) {
                        first.insert(*id, path);
                    }
                }
            }
        }
        Ok(())
    }
}

impl Model {
    pub(crate) fn new() -> Self {
        Self {
            nodes: BTreeMap::from([(0, Node::Folder(BTreeMap::new()))]),
            next: 1,
        }
    }

    pub(crate) fn fresh(&mut self, node: Node) -> Id {
        let id = self.next;
        self.next += 1;
        self.nodes.insert(id, node);
        id
    }

    pub(crate) fn link(&mut self, parent: Id, name: &str, id: Id) {
        if let Some(Node::Folder(entries)) = self.nodes.get_mut(&parent) {
            entries.insert(name.to_owned(), id);
        }
    }

    fn entry(&self, parent: Id, name: &str) -> Option<Id> {
        match self.nodes.get(&parent) {
            Some(Node::Folder(entries)) => entries.get(name).copied(),
            _ => None,
        }
    }

    fn unlink(&mut self, parent: Id, name: &str) {
        if let Some(Node::Folder(entries)) = self.nodes.get_mut(&parent) {
            entries.remove(name);
        }
    }

    fn is_folder(&self, id: Id) -> bool {
        matches!(self.nodes.get(&id), Some(Node::Folder(_)))
    }

    /// The path of `id` below the root, `.` for the root, where a name leads to it.
    pub(crate) fn path_of(&self, id: Id) -> Option<String> {
        if id == 0 {
            return Some(String::from("."));
        }
        self.flat()
            .into_iter()
            .find_map(|(path, at)| (at == id).then_some(path))
    }

    /// Each path below the root, with its inode.
    fn flat(&self) -> Vec<(String, Id)> {
        let mut out = Vec::new();
        let mut stack = vec![(String::new(), 0)];
        while let Some((path, id)) = stack.pop() {
            if let Some(Node::Folder(entries)) = self.nodes.get(&id) {
                for (name, &below) in entries {
                    let here = match path.is_empty() {
                        true => name.clone(),
                        false => format!("{path}/{name}"),
                    };
                    // No folder is ever below itself: the kernel refuses such a rename.
                    stack.push((here.clone(), below));
                    out.push((here, below));
                }
            }
        }
        out
    }

    /// The inode of each file of the tree.
    pub(crate) fn inodes(&self) -> BTreeMap<String, Id> {
        self.flat()
            .into_iter()
            .filter(|(_, id)| matches!(self.nodes.get(id), Some(Node::File(_))))
            .collect()
    }

    /// The tree as a reader sees it.
    pub(crate) fn tree(&self) -> BTreeMap<String, Entry> {
        self.flat()
            .into_iter()
            .filter_map(|(path, id)| match self.nodes.get(&id) {
                Some(Node::Folder(_)) => Some((path, Entry::Folder)),
                Some(Node::File(bytes)) => Some((path, Entry::File(bytes.clone()))),
                None => None,
            })
            .collect()
    }

    fn data(&mut self, id: Id) -> &mut Vec<u8> {
        let node = self
            .nodes
            .entry(id)
            .or_insert_with(|| Node::File(Vec::new().into()));
        if let Node::Folder(_) = node {
            *node = Node::File(Vec::new().into());
        }
        match node {
            Node::File(bytes) => Arc::make_mut(&mut bytes.0),
            Node::Folder(_) => unreachable!("made a file above"),
        }
    }

    /// Apply `event` as `choice` keeps it. An op that cannot apply, as one whose folder is gone
    /// in this tree, is passed over.
    pub(crate) fn apply(&mut self, event: &Event, choice: &Choice) {
        if *choice == Choice::Lost {
            return;
        }
        match event {
            Event::MakeFolder { parent, name, id } | Event::Create { parent, name, id } => {
                if self.is_folder(*parent) && self.entry(*parent, name).is_none() {
                    let node = match event {
                        Event::MakeFolder { .. } => Node::Folder(BTreeMap::new()),
                        _ => Node::File(Vec::new().into()),
                    };
                    self.nodes.insert(*id, node);
                    self.link(*parent, name, *id);
                }
            }
            Event::Rename {
                from,
                from_name,
                to,
                to_name,
            } => {
                let (new_name, old_name_gone) = match choice {
                    Choice::Halves {
                        new_name,
                        old_name_gone,
                    } => (*new_name, *old_name_gone),
                    _ => (true, true),
                };
                let Some(id) = self.entry(*from, from_name) else {
                    return;
                };
                if !self.is_folder(*to) {
                    return;
                }
                if old_name_gone {
                    self.unlink(*from, from_name);
                }
                if new_name {
                    self.link(*to, to_name, id);
                }
            }
            Event::Link {
                from,
                from_name,
                to,
                to_name,
            } => {
                if let Some(id) = self.entry(*from, from_name)
                    && self.entry(*to, to_name).is_none()
                {
                    self.link(*to, to_name, id);
                }
            }
            Event::Unlink { parent, name } => {
                if let Some(id) = self.entry(*parent, name)
                    && !self.is_folder(id)
                {
                    self.unlink(*parent, name);
                }
            }
            Event::RemoveFolder { parent, name } => {
                if let Some(id) = self.entry(*parent, name)
                    && matches!(self.nodes.get(&id), Some(Node::Folder(entries)) if entries.is_empty())
                {
                    self.unlink(*parent, name);
                }
            }
            Event::Write { id, at, bytes } => write(self.data(*id), *at, bytes, choice),
            Event::Cut { id, len } => {
                self.data(*id).resize(usize::try_from(*len).unwrap(), 0);
            }
            Event::Sync { .. } | Event::SyncAll { .. } | Event::Commit(_) | Event::Seen => {}
        }
    }
}

/// Put a write into `data` as `choice` keeps it.
fn write(data: &mut Vec<u8>, at: u64, bytes: &[u8], choice: &Choice) {
    let at = usize::try_from(at).unwrap();
    let end = at + bytes.len();
    let grow = |data: &mut Vec<u8>, to: usize| {
        if data.len() < to {
            data.resize(to, 0);
        }
    };
    let sector = usize::try_from(SECTOR).unwrap();
    // A sector at a time, by the offset of its start in the file: a debug build takes most of the
    // time of a test of images for a copy by bytes.
    let keep = |data: &mut Vec<u8>, kept: &dyn Fn(usize) -> bool| {
        grow(data, end);
        let mut from = at;
        while from < end {
            let start = from / sector * sector;
            let to = end.min(start + sector);
            if kept(start) {
                data[from..to].copy_from_slice(&bytes[from - at..to - at]);
            }
            from = to;
        }
    };
    match choice {
        Choice::Kept | Choice::Halves { .. } => keep(data, &|_| true),
        Choice::Lost => {}
        Choice::Prefix(len) => {
            grow(data, at + len);
            data[at..at + len].copy_from_slice(&bytes[..*len]);
        }
        Choice::LostSector(start) => {
            let start = usize::try_from(*start).unwrap();
            keep(data, &|kept| kept != start);
        }
        Choice::SizeAlone => grow(data, end),
        Choice::Pages(kept) => {
            let first = at / sector;
            keep(data, &|start| kept[start / sector - first]);
        }
    }
}

/// Where an op stands at a cut.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stand {
    OnDisk,
    Open,
    /// Its first sync failed.
    InDoubt,
}

/// Where the op at `n` stands once the sync of `id` is all that puts it on the disk.
fn stand(events: &[Event], n: usize, id: Id) -> Stand {
    events[n + 1..]
        .iter()
        .find_map(|event| match event {
            Event::Sync { id: synced, ok } if *synced == id => Some(match ok {
                true => Stand::OnDisk,
                false => Stand::InDoubt,
            }),
            _ => None,
        })
        .unwrap_or(Stand::Open)
}

/// Where the name op at `n` stands once the sync of its folder `id` is all that puts it on the
/// disk: the first sync of the folder after it that ends well writes its entries as they stand,
/// also after a sync that failed.
fn stand_of_name(events: &[Event], n: usize, id: Id) -> Stand {
    let syncs = events[n + 1..].iter().filter_map(|event| match event {
        Event::Sync { id: synced, ok } if *synced == id => Some(*ok),
        Event::SyncAll { ok } => Some(*ok),
        _ => None,
    });
    let mut stand = Stand::Open;
    for ok in syncs {
        match ok {
            true => return Stand::OnDisk,
            false => stand = Stand::InDoubt,
        }
    }
    stand
}

/// The choices of the op at `n`, empty where it is on the disk or changes nothing.
fn choices(events: &[Event], n: usize) -> Vec<Choice> {
    let two = || vec![Choice::Kept, Choice::Lost];
    match &events[n] {
        Event::MakeFolder { parent, .. }
        | Event::Create { parent, .. }
        | Event::Unlink { parent, .. }
        | Event::RemoveFolder { parent, .. }
        | Event::Link { to: parent, .. } => match stand_of_name(events, n, *parent) {
            Stand::OnDisk => Vec::new(),
            Stand::Open | Stand::InDoubt => two(),
        },
        Event::Rename { from, to, .. } if from == to => match stand_of_name(events, n, *from) {
            Stand::OnDisk => Vec::new(),
            Stand::Open | Stand::InDoubt => two(),
        },
        Event::Rename { from, to, .. } => {
            let new_name = stand_of_name(events, n, *to) == Stand::OnDisk;
            let old_name_gone = stand_of_name(events, n, *from) == Stand::OnDisk;
            let halves = |new_name, old_name_gone| Choice::Halves {
                new_name,
                old_name_gone,
            };
            match (new_name, old_name_gone) {
                (true, true) => Vec::new(),
                (true, false) => vec![Choice::Kept, halves(true, false)],
                (false, true) => vec![Choice::Kept, halves(false, true)],
                (false, false) => vec![
                    Choice::Kept,
                    Choice::Lost,
                    halves(true, false),
                    halves(false, true),
                ],
            }
        }
        Event::Cut { id, .. } => match stand(events, n, *id) {
            Stand::OnDisk => Vec::new(),
            Stand::Open | Stand::InDoubt => two(),
        },
        Event::Write { id, at, bytes } => match stand(events, n, *id) {
            Stand::OnDisk => Vec::new(),
            Stand::Open => open_write(n, *at, bytes.len()),
            Stand::InDoubt => doubtful_write(*at, bytes.len()),
        },
        Event::Sync { .. } | Event::SyncAll { .. } | Event::Commit(_) | Event::Seen => Vec::new(),
    }
}

/// Take at most `EDGES` values from the start and as many from the end.
fn edges<T: Copy>(values: &[T]) -> Vec<T> {
    match values.len() <= EVERY_EDGE {
        true => values.to_vec(),
        false => values[..EDGES]
            .iter()
            .chain(&values[values.len() - EDGES..])
            .copied()
            .collect(),
    }
}

/// The sectors or pages of the file that a write of `len` bytes at `at` meets, by their start.
fn sectors(at: u64, len: usize) -> Vec<u64> {
    let end = at + u64::try_from(len).unwrap();
    let first = at / SECTOR * SECTOR;
    (0..)
        .map(|n| first + n * SECTOR)
        .take_while(|start| *start < end)
        .collect()
}

fn open_write(n: usize, at: u64, len: usize) -> Vec<Choice> {
    let mut out = vec![Choice::Kept, Choice::Lost, Choice::SizeAlone];
    let mut lengths = BTreeSet::new();
    if len <= EVERY_PREFIX {
        lengths.extend(1..len);
    } else {
        let boundaries: Vec<usize> = sectors(at, len)
            .into_iter()
            .skip(1)
            .map(|start| usize::try_from(start - at).unwrap())
            .collect();
        lengths.extend([1, len / 2, len - 1]);
        lengths.extend(edges(&boundaries));
        // A fixed walk of lengths, so a run of the tests sees the same images each time.
        let mut seed = (n as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        for _ in 0..SAMPLED {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            lengths.insert(1 + usize::try_from(seed % (len as u64 - 1)).unwrap());
        }
    }
    out.extend(lengths.into_iter().map(Choice::Prefix));
    let met = sectors(at, len);
    if met.len() > 1 {
        out.extend(edges(&met).into_iter().map(Choice::LostSector));
    }
    out
}

fn doubtful_write(at: u64, len: usize) -> Vec<Choice> {
    let pages = sectors(at, len).len();
    let mut out = vec![Choice::Kept, Choice::Lost, Choice::SizeAlone];
    if pages <= 1 {
        return out;
    }
    let masks: Vec<Vec<bool>> = match pages <= EVERY_PAGES {
        true => (1..(1u32 << pages) - 1)
            .map(|bits| (0..pages).map(|page| bits & (1 << page) != 0).collect())
            .collect(),
        false => {
            let mut masks: Vec<Vec<bool>> = Vec::new();
            for page in edges(&(0..pages).collect::<Vec<_>>()) {
                masks.push((0..pages).map(|at| at != page).collect());
                masks.push((0..pages).map(|at| at == page).collect());
            }
            masks.push((0..pages).map(|at| at % 2 == 0).collect());
            masks.push((0..pages).map(|at| at % 2 == 1).collect());
            masks
        }
    };
    out.extend(masks.into_iter().map(Choice::Pages));
    out
}

/// Whether a choice keeps a part of a write and loses the rest.
fn short(choice: &Choice) -> bool {
    matches!(
        choice,
        Choice::Prefix(_) | Choice::LostSector(_) | Choice::SizeAlone | Choice::Pages(_)
    )
}

/// The few short choices of a write that pair with those of another write.
fn pairing(choices: &[Choice]) -> Vec<Choice> {
    let shorts: Vec<&Choice> = choices.iter().filter(|choice| short(choice)).collect();
    let mut out: Vec<Choice> = Vec::new();
    for at in [0, shorts.len() / 2, shorts.len().saturating_sub(1)] {
        if let Some(choice) = shorts.get(at)
            && !out.contains(choice)
        {
            out.push((*choice).clone());
        }
    }
    out
}

/// The sets of choices at one cut, one choice for each open op.
fn sets(open: &[Vec<Choice>]) -> Vec<Vec<Choice>> {
    let product = open.iter().try_fold(1usize, |product, choices| {
        product.checked_mul(choices.len())
    });
    if product.is_some_and(|product| product <= FULL_PRODUCT) {
        let mut sets = vec![Vec::new()];
        for choices in open {
            sets = sets
                .into_iter()
                .flat_map(|set: Vec<Choice>| {
                    choices.iter().map(move |choice| {
                        let mut set = set.clone();
                        set.push(choice.clone());
                        set
                    })
                })
                .collect();
        }
        return sets;
    }
    let all = |choice: &Choice| vec![choice.clone(); open.len()];
    let mut sets = vec![all(&Choice::Kept), all(&Choice::Lost)];
    for (n, choices) in open.iter().enumerate() {
        for choice in choices {
            for rest in [Choice::Kept, Choice::Lost] {
                let mut set = all(&rest);
                set[n] = choice.clone();
                sets.push(set);
            }
        }
    }
    for (first, firsts) in open.iter().enumerate() {
        for (second, seconds) in open.iter().enumerate().skip(first + 1) {
            for one in pairing(firsts) {
                for two in pairing(seconds) {
                    for rest in [Choice::Kept, Choice::Lost] {
                        let mut set = all(&rest);
                        set[first] = one.clone();
                        set[second] = two.clone();
                        sets.push(set);
                    }
                }
            }
        }
    }
    if open.len() <= PRODUCT_AT_MOST {
        for bits in 0..1u32 << open.len() {
            sets.push(
                (0..open.len())
                    .map(|n| match bits & (1 << n) != 0 {
                        true => Choice::Kept,
                        false => Choice::Lost,
                    })
                    .collect(),
            );
        }
    }
    // A choice that the op does not have, as `Lost` for the second half of a rename, becomes
    // its nearest one.
    sets.into_iter()
        .map(|set| {
            set.into_iter()
                .zip(open)
                .map(|(choice, choices)| match choices.contains(&choice) {
                    true => choice,
                    false => choices[choices.len() - 1].clone(),
                })
                .collect()
        })
        .collect()
}

/// Visit each image of `events` over `baseline`, at each cut of `cuts`, until `visit` gives `false`.
/// Equal images of one cut are visited once.
pub(crate) fn each(
    baseline: &Model,
    events: &[(String, Event)],
    cuts: std::ops::RangeInclusive<usize>,
    visit: &mut dyn FnMut(&Image) -> bool,
) {
    let all: Vec<Event> = events.iter().map(|(_, event)| event.clone()).collect();
    for cut in cuts {
        let before = &all[..cut];
        let open: Vec<(usize, Vec<Choice>)> = (0..cut)
            .map(|n| (n, choices(before, n)))
            .filter(|(_, choices)| !choices.is_empty())
            .collect();
        let commits: Vec<String> = before
            .iter()
            .filter_map(|event| match event {
                Event::Commit(label) => Some(label.clone()),
                _ => None,
            })
            .collect();
        let lists: Vec<Vec<Choice>> = open.iter().map(|(_, choices)| choices.clone()).collect();
        let mut seen: BTreeSet<(BTreeMap<String, Entry>, BTreeMap<String, Id>)> = BTreeSet::new();
        // Each image of the cut holds the ops before the first open one, so they run once.
        let settled = open.first().map_or(cut, |(n, _)| *n);
        let mut start = baseline.clone();
        for event in &before[..settled] {
            start.apply(event, &Choice::Kept);
        }
        for set in sets(&lists) {
            let mut model = start.clone();
            let mut said = format!("cut after {cut} of {} ops", events.len());
            let mut at = 0;
            for (n, event) in before.iter().enumerate().skip(settled) {
                let choice = match open.get(at) {
                    Some((open_n, _)) if *open_n == n => {
                        at += 1;
                        &set[at - 1]
                    }
                    _ => &Choice::Kept,
                };
                if *choice != Choice::Kept {
                    let _ = write!(said, "; {} [{}]: {choice:?}", n + 1, events[n].0);
                }
                model.apply(event, choice);
            }
            let (tree, inodes) = (model.tree(), model.inodes());
            if seen.insert((tree.clone(), inodes.clone()))
                && !visit(&Image {
                    cut,
                    said,
                    tree,
                    inodes,
                    commits: commits.clone(),
                })
            {
                return;
            }
        }
    }
}
