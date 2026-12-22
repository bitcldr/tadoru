//! A log of segments for the tests of the reads: a writer of the tests that appends frames, seals
//! and opens segments, deletes the oldest, and publishes its snapshots as the writer and the intake
//! do. It keeps a record of every row and of the segment that holds it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};

use super::{Ask, Bounds, Published, ReadError, Reads, View};
use crate::cursor::{Cursor, Order, Page};
use crate::durable::Tree;
use crate::frame::{Body, Client, IndexEntry, Row};
use crate::index::{Catalog, OpenNames, fresh_of};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::segment::{OpenSegment, Place, Rule, Sealed, remove_segment, segment_bytes};
use crate::{Filter, Kind, PolicyState, Source};

/// 2026-12-03 00:00 UTC, in milliseconds.
pub(crate) const DAY: i64 = 1_796_256_000_000;

/// The names of the rows of the tests.
const NAMES: [&str; 5] = [
    "a.example",
    "b.example",
    "c.example.org",
    "d.example.net",
    "e.example",
];

/// A row of the id `id` at `at`, from the client `10.0.0.<client>`.
pub(crate) fn row(id: u64, at: i64, client: u8) -> Row<'static> {
    Row {
        id,
        at,
        elapsed_us: 1_000 + (id % 11) as u32 * 7_000,
        qtype: 1 + (id % 3) as u16,
        rcode: 0,
        answers: 1,
        source: Source::Cache,
        dnssec: None,
        policy: PolicyState::Applied,
        block_origin: None,
        kind: Kind::Query,
        authoritative: Some(id.is_multiple_of(2)),
        extended_errors: None,
        transport: None,
        name: Some(NAMES[(id % NAMES.len() as u64) as usize]),
        client: Some(Client {
            address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, client))),
            name: None,
            group: None,
        }),
        via: None,
        upstream: None,
        block_list: None,
        block_rule: None,
        block_name: None,
        chain: None,
        path: None,
        block_group: None,
    }
}

/// The client of a row of the tests.
pub(crate) fn client_of(row: &Row<'_>) -> Option<u8> {
    match row.client?.address? {
        IpAddr::V4(address) => Some(address.octets()[3]),
        IpAddr::V6(_) => None,
    }
}

/// Rows that wait, as the intake publishes them.
#[derive(Debug)]
pub(crate) struct Chunk {
    pub(crate) rows: Vec<Row<'static>>,
}

/// The snapshot that the reads take.
pub(crate) type Snapshot = Arc<Published<Arc<Chunk>>>;

/// Where the reads take their snapshots from.
pub(crate) type Snapshots = Arc<Mutex<Snapshot>>;

/// What the record holds of a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Written {
    pub(crate) at: i64,
    pub(crate) client: u8,
    /// The segment that holds it, or `None` while it waits.
    pub(crate) segment: Option<u64>,
}

/// A log of the tests.
pub(crate) struct TestLog {
    _root: tempfile::TempDir,
    pub(crate) tree: Arc<Tree>,
    pub(crate) reads: Arc<Reads>,
    pub(crate) snapshots: Snapshots,
    open: Option<OpenSegment>,
    /// The segment of the snapshot and its synced frames.
    open_number: Option<u64>,
    frames: Vec<Arc<[IndexEntry]>>,
    /// The dictionary of the names of the open segment, as the writer keeps it.
    names: OpenNames,
    /// Whether the snapshot holds that dictionary, as the writer publishes it. Without it, the
    /// reads pass over the frames of the open segment by their blooms alone.
    pub(crate) open_names: bool,
    /// The sealed segments that stand, oldest first.
    pub(crate) sealed: Vec<(u64, Place)>,
    waiting: Vec<Row<'static>>,
    chunks: Vec<Arc<Chunk>>,
    synced: Option<u64>,
    next_number: u64,
    next_id: u64,
    pub(crate) rows: BTreeMap<u64, Written>,
    /// The segments deleted so far.
    pub(crate) deleted: Vec<u64>,
    /// How the log makes the row of an id, a time and a client.
    pub(crate) make: Make,
}

/// How a log of the tests makes its rows.
pub(crate) type Make = fn(u64, i64, u8) -> Row<'static>;

fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

impl TestLog {
    /// An empty log, whose cache of the index holds `cache` bytes.
    pub(crate) fn new(cache: usize) -> Self {
        Self::behind(cache, super::Barrier::unbound())
    }

    /// An empty log, whose cache of the index holds `cache` bytes, with its reads behind
    /// `barrier`.
    pub(crate) fn behind(cache: usize, barrier: Arc<super::Barrier>) -> Self {
        let root = tempfile::tempdir().unwrap();
        let tree = Arc::new(Tree::make(root.path(), "telemetry", free()).unwrap());
        let reads = Arc::new(Reads::behind(
            Arc::clone(&tree),
            Catalog::default(),
            cache,
            barrier,
        ));
        let empty = Arc::new(Published {
            open: None,
            frames: Vec::new(),
            names: None,
            synced: None,
            chunks: Vec::new(),
            issued: 0,
        });
        Self {
            _root: root,
            tree,
            reads,
            snapshots: Arc::new(Mutex::new(empty)),
            open: None,
            open_number: None,
            frames: Vec::new(),
            names: OpenNames::default(),
            open_names: true,
            sealed: Vec::new(),
            waiting: Vec::new(),
            chunks: Vec::new(),
            synced: None,
            next_number: 1,
            next_id: 1,
            rows: BTreeMap::new(),
            deleted: Vec::new(),
            make: row,
        }
    }

    /// The row of the id `id`, as the log made it.
    pub(crate) fn row_of(&self, id: u64) -> Row<'static> {
        let written = self.rows[&id];
        (self.make)(id, written.at, written.client)
    }

    /// Publish the state as one snapshot.
    pub(crate) fn publish(&mut self) {
        let mut chunks = self.chunks.clone();
        if !self.waiting.is_empty() {
            let chunk = Arc::new(Chunk {
                rows: std::mem::take(&mut self.waiting),
            });
            self.chunks.push(Arc::clone(&chunk));
            chunks.push(chunk);
        }
        let snapshot = Arc::new(Published {
            open: self.open_number,
            frames: self.frames.clone(),
            names: self
                .names
                .covering(self.open_number, &self.frames)
                .filter(|_| self.open_names),
            synced: self.synced,
            chunks,
            issued: self.next_id - 1,
        });
        *self
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = snapshot;
    }

    /// The last id given.
    pub(crate) const fn newest(&self) -> u64 {
        self.next_id - 1
    }

    /// Open a new segment at `at`, sealing the open one first: the seal and the open are one
    /// change of the catalog, before the publish.
    pub(crate) fn open_at(&mut self, at: i64) {
        let sealed = self.seal_open();
        let number = self.next_number;
        self.next_number += 1;
        let place = Place::of_day(at, u32::try_from(number).unwrap()).unwrap();
        let open =
            OpenSegment::open(&self.tree, place, number, [7; 16], at, segment_bytes(1024)).unwrap();
        match sealed {
            Some((sealed_number, sealed)) => {
                self.reads
                    .catalog()
                    .rolled(&sealed, sealed_number, number, place);
            }
            None => self.reads.catalog().opened(number, place),
        }
        self.open = Some(open);
        self.open_number = Some(number);
        self.frames.clear();
        self.names = OpenNames::opened(number);
        self.publish();
    }

    /// Seal the open segment with no segment after it. The snapshot keeps its frames until the
    /// next open, as the writer publishes them.
    pub(crate) fn seal(&mut self) {
        if let Some((number, sealed)) = self.seal_open() {
            self.reads.catalog().sealed(&sealed, number);
        }
    }

    /// Seal the open segment: its number and what the seal gave.
    fn seal_open(&mut self) -> Option<(u64, Sealed)> {
        let open = self.open.take()?;
        let number = open.number();
        let sealed = open.seal(Rule::Size).unwrap();
        self.sealed.push((number, sealed.place));
        Some((number, sealed))
    }

    /// A frame that a write lost: the rows of the last chunk go, and the last id of the snapshot
    /// falls. No later row takes their ids.
    pub(crate) fn lose_chunk(&mut self) {
        self.publish();
        if let Some(chunk) = self.chunks.pop() {
            for row in &chunk.rows {
                self.rows.remove(&row.id);
            }
        }
        self.publish();
    }

    /// Rows that wait at each of `times`, from the clients `clients`.
    pub(crate) fn wait(&mut self, times: &[i64], clients: &[u8]) {
        for (n, at) in times.iter().enumerate() {
            let id = self.next_id;
            self.next_id += 1;
            let client = clients[n % clients.len()];
            self.waiting.push((self.make)(id, *at, client));
            self.rows.insert(
                id,
                Written {
                    at: *at,
                    client,
                    segment: None,
                },
            );
        }
        self.publish();
    }

    /// Write every row that waits as one frame of the open segment, sync it, and publish.
    pub(crate) fn flush(&mut self) {
        self.publish();
        let rows: Vec<Row<'static>> = self
            .chunks
            .drain(..)
            .flat_map(|chunk| chunk.rows.clone())
            .collect();
        if rows.is_empty() {
            return;
        }
        let open = self.open.as_mut().expect("an open segment");
        let fresh = fresh_of(&open.names.set, &rows);
        open.append(&Body::Rows(rows.clone())).unwrap();
        open.sync().unwrap();
        let entry = open.entries().last().unwrap().clone();
        self.names.add(fresh, entry.number);
        self.frames.push(Arc::from(vec![entry]));
        for row in &rows {
            self.rows.get_mut(&row.id).unwrap().segment = Some(open.number());
        }
        self.synced = rows.last().map(|row| row.id);
        self.publish();
    }

    /// Leave `count` ids to the rows of a part that a later segment of a higher number holds, as a
    /// redaction writes a segment that one trailer cannot hold as parts. The first id left.
    pub(crate) fn skip_ids(&mut self, count: u64) -> u64 {
        let first = self.next_id;
        self.next_id += count;
        first
    }

    /// Leave `count` numbers of segments, as the reserve of a split does. The first one left.
    pub(crate) fn skip_numbers(&mut self, count: u64) -> u64 {
        let first = self.next_number;
        self.next_number += count;
        first
    }

    /// A sealed part of number `number`, in the folder of the day of `at`, with one frame of the
    /// rows of the ids `ids` at `at`, from the client `client`: it goes into the catalog as a
    /// sealed segment.
    pub(crate) fn put_part(&mut self, number: u64, ids: std::ops::Range<u64>, at: i64, client: u8) {
        let place = Place::of_day(at, u32::try_from(number).unwrap()).unwrap();
        self.tree.make_folders(&place.folder()).unwrap();
        let mut open =
            OpenSegment::open(&self.tree, place, number, [7; 16], at, segment_bytes(1024)).unwrap();
        let rows: Vec<Row<'static>> = ids.clone().map(|id| (self.make)(id, at, client)).collect();
        open.append(&Body::Rows(rows)).unwrap();
        open.sync().unwrap();
        let sealed = open.seal(Rule::Size).unwrap();
        for id in ids {
            self.rows.insert(
                id,
                Written {
                    at,
                    client,
                    segment: Some(number),
                },
            );
        }
        self.sealed.push((number, place));
        self.reads.catalog().sealed(&sealed, number);
    }

    /// Stop as a process stops: the open segment closes with no seal, and the rows that wait go.
    pub(crate) fn stop(&mut self) {
        self.open = None;
        self.chunks.clear();
        self.waiting.clear();
    }

    /// Delete the oldest sealed segment, as the prune does, and forget it. Its number.
    pub(crate) fn delete_oldest(&mut self) -> Option<u64> {
        if self.sealed.is_empty() {
            return None;
        }
        let (number, place) = self.sealed.remove(0);
        let out = self.tree.backups_out().unwrap().unwrap();
        let open = self.open.as_ref().map(OpenSegment::place);
        remove_segment(&self.tree, &out, place, open).unwrap();
        self.reads.forget(number);
        self.deleted.push(number);
        Some(number)
    }

    /// Whether the row `id` is in a segment that was deleted.
    pub(crate) fn gone(&self, id: u64) -> bool {
        self.rows[&id]
            .segment
            .is_some_and(|segment| self.deleted.contains(&segment))
    }
}

/// A check of a test of its own on each row that a page decodes, beside its filters.
pub(crate) type Keep = Arc<dyn Fn(&Row<'_>) -> bool + Send + Sync>;

/// A page that a test asks for.
#[derive(Clone)]
pub(crate) struct Asked {
    pub(crate) from: i64,
    pub(crate) to: i64,
    pub(crate) order: Order,
    pub(crate) cursor: Cursor,
    pub(crate) limit: usize,
    pub(crate) filter: Filter,
    pub(crate) keep: Keep,
    pub(crate) bounds: Bounds,
}

impl Asked {
    /// Every row, in `order`, from `cursor`.
    pub(crate) fn every(order: Order, cursor: Cursor, limit: usize) -> Self {
        Self {
            from: i64::MIN,
            to: i64::MAX,
            order,
            cursor,
            limit,
            filter: Filter::default(),
            keep: Arc::new(|_| true),
            bounds: Bounds::PAGE,
        }
    }
}

/// Run `asked` on a thread of the reads and wait for its answer.
pub(crate) fn read(
    reads: &Arc<Reads>,
    snapshots: &Snapshots,
    asked: Asked,
) -> Result<Page, ReadError> {
    let answer = start(reads, snapshots, asked).map_err(ReadError::Busy)?;
    answer.recv().expect("the read answers")
}

/// Run `asked` on a thread of the reads, with each frame that it decodes noted. Its answer, and
/// the frames that it decoded, by their segment and their number, in their order.
pub(crate) fn read_noting(
    reads: &Arc<Reads>,
    snapshots: &Snapshots,
    asked: Asked,
) -> (Result<Page, ReadError>, Vec<(u64, u32)>) {
    let decoded = super::hooks::Decoded::default();
    let answer = started(reads, snapshots, asked, Some(Arc::clone(&decoded)))
        .map_err(ReadError::Busy)
        .and_then(|answer| {
            answer
                .recv_timeout(std::time::Duration::from_secs(60))
                .expect("the read answers within a minute")
        });
    let decoded = decoded
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    (answer, decoded)
}

/// Start `asked` on a thread of the reads.
pub(crate) fn start(
    reads: &Arc<Reads>,
    snapshots: &Snapshots,
    asked: Asked,
) -> Result<std::sync::mpsc::Receiver<Result<Page, ReadError>>, super::Busy> {
    started(reads, snapshots, asked, None)
}

/// [`start`], with each frame that the read decodes noted in `decoded` where it is given.
fn started(
    reads: &Arc<Reads>,
    snapshots: &Snapshots,
    asked: Asked,
    decoded: Option<super::hooks::Decoded>,
) -> Result<std::sync::mpsc::Receiver<Result<Page, ReadError>>, super::Busy> {
    let held = Arc::clone(reads);
    let snapshots = Arc::clone(snapshots);
    reads.run(move |slot| {
        let take = || Arc::clone(&snapshots.lock().unwrap_or_else(PoisonError::into_inner));
        let view: &View<'_, Arc<Chunk>> = &|chunk: &Arc<Chunk>| chunk.rows.clone();
        let ask = Ask {
            from: asked.from,
            to: asked.to,
            order: asked.order,
            cursor: asked.cursor,
            limit: asked.limit,
            filter: &asked.filter,
        };
        let keep = Arc::clone(&asked.keep);
        let page = || {
            super::hooks::keeping(Box::new(move |row| keep(row)), || {
                held.page_within(slot, &take, view, &ask, asked.bounds, &|| true)
            })
        };
        match decoded {
            Some(decoded) => super::hooks::noting(decoded, page),
            None => page(),
        }
    })
}

/// The catalog of the sealed segments of `tree`, each with the entries of its trailer, as the
/// writer gives them at each seal. The open segment is not in it.
pub(crate) fn catalog_of(tree: &Tree) -> Catalog {
    let catalog = Catalog::default();
    for known in crate::segment::survey(tree).unwrap() {
        let Some(number) = known.number else {
            continue;
        };
        if known.shape != crate::segment::Shape::Sealed {
            continue;
        }
        let reading = crate::segment::Reading::open(tree, &known.place.path())
            .unwrap()
            .unwrap();
        let head = crate::segment::first(&reading).unwrap();
        let Ok(loaded) = super::walk::index_of(
            &reading,
            head,
            true,
            &mut super::walk::Spent::new(),
            &Bounds::PAGE,
        ) else {
            panic!("the index of segment {number} did not read");
        };
        catalog.sealed(
            &Sealed {
                place: known.place,
                entries: loaded.entries,
                damaged: false,
            },
            number,
        );
    }
    catalog
}
