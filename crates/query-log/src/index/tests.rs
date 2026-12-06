//! The two levels of the index: the entry of each segment and its copy, and the cache with its
//! bound and its holds.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Barrier};

use super::*;
use crate::frame::{IndexEntry, Kind, NAME_BLOOM_BYTES};
use crate::segment::{Place, Sealed};

/// The entry of a frame of rows of the ids `ids` at the times `at`.
fn frame(number: u32, ids: (u64, u64), at: (i64, i64), bloom: u8) -> IndexEntry {
    IndexEntry {
        kind: Kind::Rows,
        number,
        offset: 0,
        length: 0,
        first_id: ids.0,
        last_id: ids.1,
        min_at: at.0,
        max_at: at.1,
        min_elapsed_us: 10,
        max_elapsed_us: 20 + number,
        rows: u32::try_from(ids.1 - ids.0 + 1).unwrap(),
        with_name: 0,
        with_client: 0,
        name_bloom: [0; NAME_BLOOM_BYTES],
        client_bloom: [bloom; crate::frame::BLOOM_BYTES],
        bands: [0; crate::bands::BANDS],
    }
}

fn head() -> IndexEntry {
    IndexEntry {
        kind: Kind::Head,
        ..frame(0, (0, 0), (0, 0), 0)
    }
}

fn sealed(number: u64, frames: Vec<IndexEntry>) -> Sealed {
    Sealed {
        place: Place::of_day(1_796_256_000_000, u32::try_from(number).unwrap()).unwrap(),
        number,
        entries: frames,
        size: 0,
    }
}

#[test]
fn the_entry_of_a_sealed_segment_holds_the_ranges_of_its_rows_alone() {
    let entry = SegmentEntry::of_sealed(&sealed(
        3,
        vec![
            head(),
            frame(1, (10, 19), (5_000, 9_000), 0b01),
            frame(2, (20, 24), (2_000, 6_000), 0b10),
        ],
    ));
    assert_eq!(entry.number, 3);
    assert!(entry.sealed);
    assert_eq!((entry.first_id, entry.last_id), (10, 24));
    assert_eq!((entry.min_at, entry.max_at), (2_000, 9_000));
    assert_eq!((entry.min_elapsed_us, entry.max_elapsed_us), (10, 22));
    assert_eq!(entry.client_bloom, [0b11; crate::frame::BLOOM_BYTES]);
    assert_eq!(entry.rows, 15);
    let empty = SegmentEntry::of_sealed(&sealed(4, vec![head()]));
    assert_eq!(empty.rows, 0);
    assert!(std::mem::size_of::<SegmentEntry>() <= ENTRY_BYTES);
}

#[test]
fn a_copy_holds_the_segments_with_rows_of_its_range_and_a_delete_frees_its_entry() {
    let catalog = Catalog::default();
    for number in 1..=5 {
        let at = i64::try_from(number).unwrap() * 1_000;
        catalog.sealed(&sealed(
            number,
            vec![
                head(),
                frame(1, (number * 10, number * 10 + 9), (at, at + 500), 0),
            ],
        ));
    }
    catalog.sealed(&sealed(6, vec![head()]));
    let open = Place::of_day(1_796_256_000_000, 7).unwrap();
    catalog.opened(7, open);
    assert_eq!(catalog.len(), 6);
    let copy = catalog.copy(Some(7), |segment| {
        segment.max_at >= 2_000 && segment.min_at <= 3_000
    });
    let numbers: Vec<u64> = copy.segments.iter().map(|segment| segment.number).collect();
    assert_eq!(numbers, [2, 3], "a segment with no row is not copied");
    assert_eq!(copy.open, Some((7, open)));
    assert_eq!(copy.place_of(3), Some(copy.segments[1].place));
    assert_eq!(copy.place_of(4), None);
    // A seal since the snapshot: the copy still names the place of its open segment.
    let copy = catalog.copy(Some(5), |_| true);
    assert_eq!(copy.open.map(|(number, _)| number), Some(5));
    catalog.forget(2);
    catalog.forget(3);
    assert_eq!(catalog.len(), 4);
    let copy = catalog.copy(None, |_| true);
    let numbers: Vec<u64> = copy.segments.iter().map(|segment| segment.number).collect();
    assert_eq!(numbers, [1, 4, 5]);
    assert_eq!(copy.open, None);
}

/// `count` entries of frames, as a load of an index gives them.
fn entries(count: u32) -> Vec<IndexEntry> {
    (0..count)
        .map(|n| frame(n, (u64::from(n) + 1, u64::from(n) + 1), (0, 0), 0))
        .collect()
}

/// The bytes that an index of `count` entries counts against the bound.
fn bytes_of(count: u32) -> usize {
    count as usize * std::mem::size_of::<IndexEntry>() + std::mem::size_of::<SegmentIndex>()
}

#[test]
fn the_cache_puts_the_least_used_index_out_first_and_loads_once() {
    let cache = Cache::new(bytes_of(10) * 2 + 1);
    let loads = std::cell::Cell::new(0);
    let get = |number| {
        cache
            .get::<CacheFull>(number, || {
                loads.set(loads.get() + 1);
                Ok(entries(10))
            })
            .unwrap()
    };
    drop(get(1));
    drop(get(2));
    drop(get(1));
    assert_eq!((cache.len(), loads.get()), (2, 2));
    // Room for a third: the least used, 2, goes.
    drop(get(3));
    assert_eq!((cache.len(), loads.get()), (2, 3));
    assert_eq!(cache.charged(), bytes_of(10) * 2);
    drop(get(1));
    assert_eq!(loads.get(), 3, "1 stayed");
    drop(get(2));
    assert_eq!(loads.get(), 4, "2 went, and 3 goes for it");
    drop(get(1));
    assert_eq!(loads.get(), 4);
    assert_eq!(cache.charged(), bytes_of(10) * 2);
}

#[test]
fn an_index_counts_until_its_last_read_lets_it_go_and_holds_alone_fill_the_cache() {
    let cache = Cache::new(bytes_of(10) * 2 + 1);
    let held = cache.get::<CacheFull>(1, || Ok(entries(10))).unwrap();
    let also = cache.get::<CacheFull>(2, || Ok(entries(10))).unwrap();
    assert!(Arc::ptr_eq(
        &held,
        &cache.get::<CacheFull>(1, || unreachable!()).unwrap()
    ));
    // The segment went: its index leaves the cache, and still counts while a read holds it.
    cache.forget(1);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.charged(), bytes_of(10) * 2);
    // Two holds alone fill the cache: the next index finds no room, and nothing was put out
    // that a read holds.
    assert_eq!(
        cache.get::<CacheFull>(3, || Ok(entries(10))).unwrap_err(),
        CacheFull
    );
    assert_eq!(cache.len(), 0, "the index that only the cache held went");
    assert_eq!(cache.charged(), bytes_of(10) * 2);
    drop(held);
    assert_eq!(cache.charged(), bytes_of(10));
    let third = cache.get::<CacheFull>(3, || Ok(entries(10))).unwrap();
    assert_eq!(cache.charged(), bytes_of(10) * 2);
    drop((also, third));
    assert_eq!(cache.charged(), bytes_of(10));
    assert_eq!(third_number(&cache), Some(3));
}

/// The one index that the cache holds, if it holds one.
fn third_number(cache: &Cache) -> Option<u64> {
    (cache.len() == 1).then(|| {
        cache
            .get::<CacheFull>(3, || unreachable!())
            .unwrap()
            .number()
    })
}

#[test]
fn an_index_counts_the_bytes_of_its_allocation_and_keeps_no_spare_room() {
    let cache = Cache::new(INDEX_CACHE);
    let index = cache
        .get::<CacheFull>(1, || {
            let mut loaded = Vec::with_capacity(100);
            loaded.extend(entries(10));
            Ok(loaded)
        })
        .unwrap();
    assert_eq!(index.room(), 10, "the load gave back its spare room");
    assert_eq!(index.bytes(), bytes_of(10));
    assert_eq!(cache.charged(), bytes_of(10));
}

#[test]
fn a_delete_during_a_load_leaves_no_index_of_the_segment_in_the_cache() {
    let cache = Cache::new(INDEX_CACHE);
    let (loading, deleted) = (Barrier::new(2), Barrier::new(2));
    std::thread::scope(|scope| {
        let load = scope.spawn(|| {
            cache
                .get::<CacheFull>(1, || {
                    loading.wait();
                    deleted.wait();
                    Ok(entries(10))
                })
                .unwrap()
        });
        loading.wait();
        cache.forget(1);
        deleted.wait();
        let index = load.join().unwrap();
        assert_eq!(index.number(), 1, "the read that loaded it still has it");
        assert_eq!(
            cache.len(),
            0,
            "the cache keeps no index of a deleted segment"
        );
        assert_eq!((cache.charged(), cache.kept_bytes()), (bytes_of(10), 0));
        drop(index);
    });
    assert_eq!(cache.charged(), 0);
    // A later load of another segment goes into the cache as before.
    drop(cache.get::<CacheFull>(2, || Ok(entries(10))).unwrap());
    assert_eq!(cache.len(), 1);
}

#[test]
fn a_load_that_panics_ends_its_load_and_a_later_load_is_kept() {
    let cache = Cache::new(INDEX_CACHE);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        cache.get::<CacheFull>(1, || panic!("a load of the test panics"))
    }));
    assert!(panicked.is_err());
    assert_eq!(cache.loading(), 0, "the load that panicked ended");
    drop(cache.get::<CacheFull>(1, || Ok(entries(10))).unwrap());
    assert_eq!((cache.len(), cache.loading()), (1, 0));
}

#[test]
fn a_roll_seals_a_segment_and_opens_the_next_in_one_change() {
    let catalog = Catalog::default();
    let first = Place::of_day(1_796_256_000_000, 1).unwrap();
    let next = Place::of_day(1_796_256_000_000, 2).unwrap();
    catalog.opened(1, first);
    catalog.rolled(
        &sealed(1, vec![head(), frame(1, (1, 10), (1_000, 2_000), 0)]),
        2,
        next,
    );
    // A read of the snapshot that names the next segment finds the sealed one.
    let copy = catalog.copy(Some(2), |_| true);
    assert_eq!(copy.segments.len(), 1);
    assert_eq!(copy.open, Some((2, next)));
    // A read of the snapshot before it still finds the place of its open segment.
    let copy = catalog.copy(Some(1), |segment| segment.number < 1);
    assert!(copy.segments.is_empty());
    assert_eq!(copy.open, Some((1, first)));
}
