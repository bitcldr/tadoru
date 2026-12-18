//! What the reads of a stopped store answer, as its next start reads it: each row through the
//! pages of the reads, and the keys of the top lists over its days, with the open hour that the
//! start counts.

use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::backup::TREE;
use crate::cursor::{Cursor, Direction, Order, Sort};
use crate::durable::Tree;
use crate::flow::testing::{STATS_DAYS, free};
use crate::index::Catalog;
use crate::reads::testing::{Asked, read};
use crate::reads::{Published, Reads};
use crate::rollup::OPEN_HOUR;
use crate::rollup::bench::Bench;
use crate::segment::{self, Start};
use crate::stats::{Stats, View};
use crate::{Column, OTHER, StoredRow, Top};

/// What the reads of a store answer.
pub(super) struct Answers {
    /// Each row of the pages, newest first, with its id.
    pub(super) rows: Vec<(i64, StoredRow)>,
    /// The rows that the pages passed over because this build cannot read them.
    pub(super) unreadable: u64,
    /// The keys of the top names and of the top clients.
    pub(super) names: Vec<String>,
    pub(super) clients: Vec<String>,
}

impl Answers {
    /// The keys of the top list of `column`.
    pub(super) fn keys(&self, column: Column) -> &[String] {
        match column {
            Column::Name => &self.names,
            Column::Client => &self.clients,
        }
    }
}

/// Whether `row`, as a page gives it, holds a field of `column`.
pub(super) fn answers_with(row: &StoredRow, column: Column) -> bool {
    match column {
        Column::Name => {
            row.name.is_some()
                || row.upstream.is_some()
                || row.block_rule.is_some()
                || row.block_name.is_some()
                || row.chain.is_some()
                || row.path.is_some()
        }
        Column::Client => {
            row.client.is_some()
                || row.client_name.is_some()
                || row.client_group.is_some()
                || row.via.is_some()
                || row.block_group.is_some()
                || row.transport.is_some()
        }
    }
}

/// What the reads of the stopped store of the state root `root` answer at `now`, from `from`
/// on, once a start of the rollups and of the log ran there: the pages of every row, and the top
/// lists of the names and of the clients with the view of the open hour that the start counted.
pub(super) fn read_back(root: &Path, from: i64, now: i64) -> Answers {
    let (mut bench, _) = Bench::start(root, now, OPEN_HOUR, STATS_DAYS);
    let view = View::of(&mut bench.rollups).expect("a view of the open hour");
    drop(bench);
    let tree = Arc::new(Tree::make(root, TREE, free()).unwrap());
    let begin = Start {
        store: [14; 16],
        now,
        covered: None,
        size_bound: 4 << 10,
        bound: crate::frame::HeadBound::Unknown,
    };
    let started = segment::start(&tree, &begin).unwrap();
    let newest = started.report.newest();
    let reads = Arc::new(Reads::new(Arc::clone(&tree), Catalog::of_start(&started)));
    let snapshots = Arc::new(Mutex::new(Arc::new(Published {
        open: Some(started.open.number()),
        frames: vec![Arc::from(started.open.entries().to_vec())],
        names: None,
        synced: newest,
        chunks: Vec::new(),
        issued: newest.unwrap_or(0),
    })));

    let order = Order {
        sort: Sort::Time,
        direction: Direction::Descending,
    };
    let (mut rows, mut unreadable, mut cursor) = (Vec::new(), 0, Cursor::Newest);
    for _ in 0..1_000 {
        let page = read(&reads, &snapshots, Asked::every(order, cursor, 100)).unwrap();
        unreadable += page.unreadable;
        rows.extend(page.rows.into_iter().map(|logged| (logged.id, logged.row)));
        match page.before {
            Some(at) => cursor = Cursor::Before(at),
            None => break,
        }
    }

    let stats = Arc::new(Stats::new(
        Tree::make(root, TREE, free()).unwrap(),
        STATS_DAYS,
    ));
    stats.publish(view);
    let top = |which: Top| -> Vec<String> {
        let (stats, held, snapshots) = (
            Arc::clone(&stats),
            Arc::clone(&reads),
            Arc::clone(&snapshots),
        );
        let answer = reads
            .run(move |slot| {
                let take = || Arc::clone(&snapshots.lock().unwrap());
                stats.top(slot, &held, &take, which, (from, now), 1_000, now)
            })
            .unwrap()
            .recv()
            .unwrap()
            .unwrap();
        answer
            .answer
            .ranked
            .into_iter()
            .map(|ranked| ranked.key)
            .filter(|key| key != OTHER)
            .collect()
    };
    Answers {
        rows,
        unreadable,
        names: top(Top::Domains),
        clients: top(Top::Clients),
    }
}
