//! What a bench reads of the files of a store, with plain reads that the counts of the layer do
//! not see: every frame of every segment, the footers, and the seals and the daily lists of the
//! month files.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use query_log::frame::{self, Before, Body, Footer, Kind, Read};

/// One frame of a segment, by its header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: Kind,
    pub rows: u32,
    pub body_len: u32,
    pub len: usize,
    pub first_id: u64,
    pub last_id: u64,
    pub min_at: i64,
    /// The questions of a counts frame.
    pub queries: u64,
}

/// One segment file: its path below the store, its size, its blocks on the disk, its frames in
/// their order, and whether a footer that reads ends it.
#[derive(Debug, Clone)]
pub struct Segment {
    pub path: String,
    pub len: u64,
    pub blocks: u64,
    pub frames: Vec<Frame>,
    pub footer: bool,
}

impl Segment {
    /// Whether a row of the segment is from before `at`.
    pub fn rows_before(&self, at: i64) -> bool {
        self.frames
            .iter()
            .any(|frame| frame.kind == Kind::Rows && frame.min_at < at)
    }
}

fn files(folder: &Path, extension: &str, into: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            files(&path, extension, into);
        } else if path.extension().is_some_and(|found| found == extension) {
            into.push(path);
        }
    }
}

/// Each frame of `bytes` that reads, from the start to the first that does not.
fn frames(bytes: &[u8], mut each: impl FnMut(&frame::Header, &Body<'_>)) {
    let mut at = 0;
    let mut unpacked = Vec::new();
    while let Ok(Read::Valid { header, body }) =
        frame::read(bytes, at, Before::default(), &mut unpacked)
    {
        each(&header, &body);
        at += header.frame_len();
    }
}

/// Every segment of the store whose folder is `telemetry`, in the order of the log.
pub fn segments(telemetry: &Path) -> Vec<Segment> {
    let mut paths = Vec::new();
    files(&telemetry.join("log"), "seg", &mut paths);
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let bytes = std::fs::read(&path).expect("a segment that reads");
            let meta = std::fs::metadata(&path).expect("the size of a segment");
            let mut found = Vec::new();
            frames(&bytes, |header, body| {
                let queries = match body {
                    Body::Counts(groups) => groups.iter().map(|group| group.counters.queries).sum(),
                    _ => 0,
                };
                found.push(Frame {
                    kind: header.kind,
                    rows: header.rows,
                    body_len: header.body_len,
                    len: header.frame_len(),
                    first_id: header.first_id,
                    last_id: header.last_id,
                    min_at: header.min_at,
                    queries,
                });
            });
            Segment {
                path: path.strip_prefix(telemetry).map_or_else(
                    |_| path.display().to_string(),
                    |path| path.display().to_string(),
                ),
                len: meta.len(),
                blocks: meta.blocks() * 512,
                frames: found,
                footer: Footer::read(&bytes).is_ok(),
            }
        })
        .collect()
}

/// What the month files of a store hold.
#[derive(Debug, Default, Clone)]
pub struct Months {
    /// The end of the newest hour that a seal covers.
    pub sealed_to: i64,
    pub seals: usize,
    /// The day of each daily list.
    pub daily: BTreeSet<i64>,
    pub marks: usize,
    pub len: u64,
    pub blocks: u64,
}

/// The month files of the store whose folder is `telemetry`.
pub fn months(telemetry: &Path) -> Months {
    let mut paths = Vec::new();
    files(
        &telemetry.join(query_log::rollup::MONTH_FOLDER),
        "rollup",
        &mut paths,
    );
    let mut months = Months::default();
    for path in paths {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if let Ok(meta) = std::fs::metadata(&path) {
            months.len += meta.len();
            months.blocks += meta.blocks() * 512;
        }
        frames(&bytes, |_, body| match body {
            Body::Seal(seal) => {
                months.seals += 1;
                let end = seal.hour + i64::from(seal.hours) * query_log::rollup::HOUR_MS;
                months.sealed_to = months.sealed_to.max(end);
            }
            Body::DailyLists(lists) => {
                months.daily.insert(lists.day);
            }
            Body::Mark(_) => months.marks += 1,
            _ => {}
        });
    }
    months
}
