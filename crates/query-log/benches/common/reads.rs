//! The reads of a stored log, joined as a start joins them, and the asks of the planted rows.
//!
//! A store that no flow runs is read the way a restart reads it: `segment::start` gives the
//! catalog and the open segment, and the snapshot holds the synced frames of that segment and no
//! row that waits. So these reads leave out the rows that wait of a running server.
//!
//! Each read runs on a thread of the reads, as a page of the API does, and gives the time that
//! its thread ran on the CPU over the job. The kernel adds the time of a running thread to its
//! `schedstat` only once the thread stops, so the job notes its thread and the time at its start,
//! and the caller reads that thread again once it waits for its next job.

use std::net::IpAddr;
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use query_log::durable::Tree;
use query_log::index::Catalog;
use query_log::reads::{Ask, Published, ReadError, Reads, Slot};
use query_log::stats::Rounded;
use query_log::{
    Cursor, Direction, Filter, HourStats, Latency, NameFilter, NamePart, Order, Page, RankedTop,
    Sort, Stats, StatsError, Top, testing,
};

use super::measure;
use super::tree::{free, settings};
use super::workload::{ONE_NAME, RARE_CLIENT, RARE_PART, RARE_ZONE};

/// The reads of one stored log: the reads of the rows, the reads of the stats, and the snapshot
/// that a start gives them. A new one holds an empty cache of the index and an empty catalog of
/// the month files.
pub struct Opened {
    pub reads: Arc<Reads>,
    pub stats: Arc<Stats>,
    pub published: Arc<Published<()>>,
}

/// What a read on a thread of the reads gave, and the nanoseconds that its thread ran on the CPU.
pub struct Ran<T> {
    pub answer: T,
    /// The nanoseconds that the thread of the read ran on the CPU over the job.
    pub cpu: u64,
    /// From the hand-over of the job to the receipt of its answer: no check of the bench and no
    /// read of the CPU after it.
    pub wall: Duration,
    /// `rchar` and `read_bytes` of the process over the same span. `rchar` also holds the read of
    /// `schedstat` that the job makes at its start, under a hundred bytes.
    pub rchar: u64,
    pub read_bytes: u64,
}

/// One page to ask, owned, so it goes to a thread of the reads.
#[derive(Debug, Clone)]
pub struct Asked {
    pub from: i64,
    pub to: i64,
    pub order: Order,
    pub cursor: Cursor,
    pub limit: usize,
    pub filter: Filter,
}

impl Asked {
    /// The newest `limit` rows of `filter` from `from` to `to`, both included.
    pub fn newest(from: i64, to: i64, limit: usize, filter: Filter) -> Self {
        Self {
            from,
            to,
            order: Order::NEWEST_FIRST,
            cursor: Cursor::Newest,
            limit,
            filter,
        }
    }

    /// The slowest `limit` rows from `from` to `to`, then the newest of the same time.
    pub fn slowest(from: i64, to: i64, limit: usize) -> Self {
        Self {
            order: Order {
                sort: Sort::Duration,
                direction: Direction::Descending,
            },
            ..Self::newest(from, to, limit, Filter::default())
        }
    }
}

/// The rows of the planted client.
pub fn client_filter() -> Filter {
    Filter {
        client: Some(IpAddr::V4(RARE_CLIENT)),
        ..Filter::default()
    }
}

/// The one row of the planted name.
pub fn name_filter() -> Filter {
    Filter {
        name: Some(NameFilter::exact(&testing::name(ONE_NAME))),
        ..Filter::default()
    }
}

/// The rows of the planted names of the part, as a subtree: every one of them is under
/// [`RARE_ZONE`], and no other name is.
pub fn subtree_filter() -> Filter {
    Filter {
        name: NameFilter::subtree(&testing::name(RARE_ZONE)),
        ..Filter::default()
    }
}

/// The rows whose names hold the planted part: the scan of the dictionaries.
pub fn part_filter() -> Filter {
    Filter {
        name_contains: NamePart::new(RARE_PART),
        ..Filter::default()
    }
}

/// The id of this thread.
fn thread_id() -> Option<u32> {
    let link = std::fs::read_link("/proc/thread-self").ok()?;
    link.file_name()?.to_str()?.parse().ok()
}

/// Whether the thread `tid` of this process runs now, or is about to.
fn running(tid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/self/task/{tid}/stat"))
        .ok()
        .and_then(|stat| {
            let (_, after) = stat.rsplit_once(')')?;
            after.split_whitespace().next().map(|state| state == "R")
        })
        .unwrap_or(false)
}

/// What the process read: `rchar`, the bytes that its reads asked for, and `read_bytes`, the bytes
/// that the block layer read from the device for it.
pub fn read_io() -> (u64, u64) {
    let io = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
    let field = |name: &str| {
        io.lines()
            .find_map(|line| line.strip_prefix(name)?.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    (field("rchar:"), field("read_bytes:"))
}

/// Advise the kernel to drop the pages of every file under `folder` from its cache, and give how
/// many files took the advice. The advice can be passed over, and a page that a process still
/// maps stays. The pages of a file that a sync covered are clean, so they can go at once.
pub fn evict(folder: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return 0;
    };
    let mut advised = 0;
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            advised += evict(&path);
        } else if let Ok(file) = std::fs::File::open(&path)
            && rustix::fs::fadvise(file.as_fd(), 0, None, rustix::fs::Advice::DontNeed).is_ok()
        {
            advised += 1;
        }
    }
    advised
}

/// Whether `path` is on a file system in memory, whose reads never reach a device.
pub fn in_memory(path: &Path) -> bool {
    const TMPFS: u64 = 0x0102_1994;
    const RAMFS: u64 = 0x8584_58f6;
    rustix::fs::statfs(path).is_ok_and(|stat| {
        let kind = u64::try_from(stat.f_type).unwrap_or(0);
        kind == TMPFS || kind == RAMFS
    })
}

impl Opened {
    /// Start the log of the store in `root` as a restart does, with the clock at `now`, and join
    /// its catalog and its open segment to new reads, and the month files to new stats.
    pub fn new(root: &Path, now: i64) -> Self {
        let tree = Tree::make(root, "telemetry", free()).expect("the tree of the store");
        let started = query_log::segment::start(
            &tree,
            &query_log::segment::Start {
                store: [0; 16],
                now,
                covered: None,
                size_bound: settings().size_bound,
                bound: query_log::frame::HeadBound::Unknown,
            },
        )
        .expect("a start of the log");
        let published = Arc::new(Published::<()> {
            open: Some(started.open.number()),
            frames: vec![Arc::from(started.open.entries().to_vec())],
            names: None,
            synced: started.report.last_id,
            chunks: Vec::new(),
            issued: started.report.last_id.unwrap_or(0),
        });
        let reads = Arc::new(Reads::new(Arc::new(tree), Catalog::of_start(&started)));
        drop(started);
        let tree = Tree::make(root, "telemetry", free()).expect("the tree of the stats");
        Self {
            reads,
            stats: Arc::new(Stats::new(tree, settings().stats_days)),
            published,
        }
    }

    /// Run `job` on a free thread of the reads, and wait for its answer.
    fn on_thread<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Slot, &Self) -> T + Send + 'static,
    ) -> Ran<T> {
        let held = Self {
            reads: Arc::clone(&self.reads),
            stats: Arc::clone(&self.stats),
            published: Arc::clone(&self.published),
        };
        let (io, handed) = (read_io(), Instant::now());
        let (answer, tid, began) = self
            .reads
            .run(move |slot| {
                let tid = thread_id();
                let began = tid.and_then(measure::cpu_nanos).unwrap_or(0);
                (job(slot, &held), tid, began)
            })
            .expect("a free thread of the reads")
            .recv()
            .expect("the read answers");
        let (wall, io_after) = (handed.elapsed(), read_io());
        let cpu = tid.map_or(0, |tid| {
            let waited = Instant::now();
            while running(tid) && waited.elapsed() < Duration::from_millis(100) {
                std::thread::sleep(Duration::from_micros(100));
            }
            measure::cpu_nanos(tid).unwrap_or(0).saturating_sub(began)
        });
        Ran {
            answer,
            cpu,
            wall,
            rchar: io_after.0.saturating_sub(io.0),
            read_bytes: io_after.1.saturating_sub(io.1),
        }
    }

    /// The questions of each hour that starts from `from` to `to`, at `now`.
    pub fn hourly(
        &self,
        (from, to): (i64, i64),
        now: i64,
    ) -> Ran<Result<Vec<HourStats>, StatsError>> {
        self.on_thread(move |_, opened| opened.stats.hourly(from, to, now))
    }

    /// The bands of the time taken of the hours from `from` to `to`, at `now`.
    pub fn latency(&self, (from, to): (i64, i64), now: i64) -> Ran<Result<Latency, StatsError>> {
        self.on_thread(move |_, opened| opened.stats.latency(from, to, now))
    }

    /// One page of `asked`.
    pub fn page(&self, asked: Asked) -> Ran<Result<Page, ReadError>> {
        self.on_thread(move |slot, opened| {
            let ask = Ask {
                from: asked.from,
                to: asked.to,
                order: asked.order,
                cursor: asked.cursor,
                limit: asked.limit,
                filter: &asked.filter,
            };
            let published = Arc::clone(&opened.published);
            opened
                .reads
                .page(slot, &|| Arc::clone(&published), &|_: &()| Vec::new(), &ask)
        })
    }

    /// The busiest `limit` names of the hours from `from` to `to`, at `now`.
    pub fn top_names(
        &self,
        (from, to): (i64, i64),
        limit: usize,
        now: i64,
    ) -> Ran<Result<Rounded<RankedTop>, StatsError>> {
        self.on_thread(move |slot, opened| {
            let published = Arc::clone(&opened.published);
            opened.stats.top(
                slot,
                &opened.reads,
                &|| Arc::clone(&published),
                Top::Domains,
                (from, to),
                limit,
                now,
            )
        })
    }
}
