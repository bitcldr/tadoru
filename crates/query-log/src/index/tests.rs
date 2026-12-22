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
        entries: frames,
        damaged: false,
    }
}

#[test]
fn the_entry_of_a_sealed_segment_holds_the_ranges_of_its_rows_alone() {
    let entry = SegmentEntry::of_sealed(
        &sealed(
            3,
            vec![
                head(),
                frame(1, (10, 19), (5_000, 9_000), 0b01),
                frame(2, (20, 24), (2_000, 6_000), 0b10),
            ],
        ),
        3,
    );
    assert_eq!(entry.number, 3);
    assert!(entry.sealed);
    assert_eq!((entry.first_id, entry.last_id), (10, 24));
    assert_eq!((entry.min_at, entry.max_at), (2_000, 9_000));
    assert_eq!((entry.min_elapsed_us, entry.max_elapsed_us), (10, 22));
    assert_eq!(entry.client_bloom, [0b11; crate::frame::BLOOM_BYTES]);
    assert_eq!(entry.rows, 15);
    let empty = SegmentEntry::of_sealed(&sealed(4, vec![head()]), 4);
    assert_eq!(empty.rows, 0);
    assert!(std::mem::size_of::<SegmentEntry>() <= ENTRY_BYTES);
}

#[test]
fn a_copy_holds_the_segments_with_rows_of_its_range_and_a_delete_frees_its_entry() {
    let catalog = Catalog::default();
    for number in 1..=5 {
        let at = i64::try_from(number).unwrap() * 1_000;
        catalog.sealed(
            &sealed(
                number,
                vec![
                    head(),
                    frame(1, (number * 10, number * 10 + 9), (at, at + 500), 0),
                ],
            ),
            number,
        );
    }
    catalog.sealed(&sealed(6, vec![head()]), 6);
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
                Ok(entries(10).into())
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
    let held = cache
        .get::<CacheFull>(1, || Ok(entries(10).into()))
        .unwrap();
    let also = cache
        .get::<CacheFull>(2, || Ok(entries(10).into()))
        .unwrap();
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
        cache
            .get::<CacheFull>(3, || Ok(entries(10).into()))
            .unwrap_err(),
        CacheFull
    );
    assert_eq!(cache.len(), 0, "the index that only the cache held went");
    assert_eq!(cache.charged(), bytes_of(10) * 2);
    drop(held);
    assert_eq!(cache.charged(), bytes_of(10));
    let third = cache
        .get::<CacheFull>(3, || Ok(entries(10).into()))
        .unwrap();
    assert_eq!(cache.charged(), bytes_of(10) * 2);
    drop((also, third));
    assert_eq!(cache.charged(), bytes_of(10));
    assert!(holds_third(&cache));
}

/// Whether the one index that the cache holds is the index of the segment 3: a get of it loads
/// nothing.
fn holds_third(cache: &Cache) -> bool {
    cache.len() == 1 && cache.get::<CacheFull>(3, || unreachable!()).is_ok()
}

#[test]
fn an_index_counts_the_bytes_of_its_allocation_and_keeps_no_spare_room() {
    let cache = Cache::new(INDEX_CACHE);
    let index = cache
        .get::<CacheFull>(1, || {
            let mut loaded = Vec::with_capacity(100);
            loaded.extend(entries(10));
            Ok(loaded.into())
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
                    Ok(entries(10).into())
                })
                .unwrap()
        });
        loading.wait();
        cache.forget(1);
        deleted.wait();
        let index = load.join().unwrap();
        assert_eq!(
            index.entries().len(),
            10,
            "the read that loaded it still has it"
        );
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
    drop(
        cache
            .get::<CacheFull>(2, || Ok(entries(10).into()))
            .unwrap(),
    );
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
    drop(
        cache
            .get::<CacheFull>(1, || Ok(entries(10).into()))
            .unwrap(),
    );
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
        1,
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

/// The longest that a test waits for another thread.
const OUTER: std::time::Duration = std::time::Duration::from_secs(60);

/// A gate that threads wait at until it opens, for [`OUTER`] at most.
#[derive(Default)]
struct Gate {
    open: std::sync::Mutex<bool>,
    opened: std::sync::Condvar,
}

impl Gate {
    fn wait(&self) {
        let open = self.open.lock().unwrap();
        let (open, _) = self
            .opened
            .wait_timeout_while(open, OUTER, |open| !*open)
            .unwrap();
        assert!(*open, "the gate opened in time");
    }

    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
}

/// Opens its gate when it ends, by its end or by a panic.
struct Opens<'g>(&'g Gate);

impl Drop for Opens<'_> {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// A dictionary of `count` names of `width` bytes each, in their order.
fn dictionary(count: usize, width: usize) -> Dictionary {
    let mut names = Dictionary::default();
    for n in 0..count {
        names.push(&format!("{n:0width$}"));
    }
    names
}

/// The dictionary of a segment counts in the charge of its index, with no spare room: a read
/// that holds the index holds its names too. Break: leave the names out of the charge.
#[test]
fn the_dictionary_of_a_segment_counts_in_the_charge_of_its_index() {
    let cache = Cache::new(INDEX_CACHE);
    let index = cache
        .get::<CacheFull>(1, || {
            Ok(Loaded {
                entries: entries(10),
                names: Some(dictionary(3, 9)),
                file: None,
            })
        })
        .unwrap();
    let names = index.names().unwrap();
    assert_eq!(names.len(), 3);
    assert_eq!(
        names.bytes(),
        3 * 9 + 3 * 4,
        "the load gave back the spare room"
    );
    assert_eq!(index.bytes(), bytes_of(10) + names.bytes());
    assert_eq!(cache.charged(), index.bytes());
    drop(index);
    cache.forget(1);
    assert_eq!(cache.charged(), 0);
}

/// The largest index that a read accepts, with `MAX_ENTRIES` entries and a dictionary of
/// `MAX_NAMES` names in `MAX_NAME_BYTES`, counts at most `INDEX_HELD`. A read of each thread
/// loads one at the same time, and all of them fit in the cache while each read holds its own;
/// one more finds no room. Once a read lets go, the next load finds room, and an index whose
/// segment went while a read holds it counts until the read lets it go. With no hold of a read, a
/// load puts the least used index out. Break: leave the ends of the names out of `INDEX_HELD`.
#[test]
fn the_largest_indexes_of_every_read_thread_fit_in_the_cache_at_once() {
    use crate::frame::{MAX_ENTRIES, MAX_NAME_BYTES, MAX_NAMES};
    use crate::reads::READ_THREADS;
    let largest = || Loaded {
        entries: entries(u32::try_from(MAX_ENTRIES).unwrap()),
        names: Some(dictionary(MAX_NAMES, MAX_NAME_BYTES / MAX_NAMES)),
        file: None,
    };
    let cache = Cache::new(INDEX_CACHE);
    let gate = Gate::default();
    let (started, arrivals) = std::sync::mpsc::channel();
    let held: Vec<Arc<SegmentIndex>> = std::thread::scope(|scope| {
        // The loads go on when this ends, also where an assertion fails first.
        let opens = Opens(&gate);
        let loads: Vec<_> = (1..=READ_THREADS as u64)
            .map(|number| {
                let (cache, gate, largest) = (&cache, &gate, &largest);
                let started = started.clone();
                scope.spawn(move || {
                    cache
                        .get::<CacheFull>(number, || {
                            let loaded = largest();
                            let _ = started.send(());
                            gate.wait();
                            Ok(loaded)
                        })
                        .unwrap()
                })
            })
            .collect();
        for _ in 0..READ_THREADS {
            arrivals.recv_timeout(OUTER).expect("each read loads");
        }
        // Every read loads at once, and a load counts once it is read.
        assert_eq!((cache.loading(), cache.charged()), (READ_THREADS, 0));
        drop(opens);
        loads.into_iter().map(|load| load.join().unwrap()).collect()
    });
    for index in &held {
        assert_eq!(index.names().unwrap().len(), MAX_NAMES);
        assert!(
            index.bytes() <= INDEX_HELD,
            "{} > {INDEX_HELD}",
            index.bytes()
        );
    }
    assert!(cache.charged() <= INDEX_CACHE);
    assert_eq!(cache.len(), READ_THREADS);
    let more = READ_THREADS as u64 + 1;
    let full = cache.charged();
    assert_eq!(
        cache.get::<CacheFull>(more, || Ok(largest())).unwrap_err(),
        CacheFull,
        "the holds of the reads leave no room"
    );
    assert_eq!(cache.len(), 0, "the cache let its own holds go");
    assert_eq!(cache.charged(), full, "the reads still hold theirs");
    // The first read lets go, and the next load finds room.
    let mut held = held.into_iter();
    drop(held.next());
    let next = cache.get::<CacheFull>(more, || Ok(largest())).unwrap();
    assert!(cache.charged() <= INDEX_CACHE);
    // The segment of a held index goes: it counts until its read lets it go. The reads loaded the
    // segments 1 to `READ_THREADS` in this order, so the second held index is the segment 2.
    let second = held.next().unwrap();
    let bytes = second.bytes();
    let before = cache.charged();
    cache.forget(2);
    assert_eq!(cache.charged(), before);
    drop(second);
    assert_eq!(cache.charged(), before - bytes);
    drop((held, next));
    // With no hold of a read, the cache keeps as many as fit, and a load puts the least used out.
    for number in 10..10 + READ_THREADS as u64 - 1 {
        drop(cache.get::<CacheFull>(number, || Ok(largest())).unwrap());
    }
    assert_eq!(cache.len(), READ_THREADS);
    drop(cache.get::<CacheFull>(more, || unreachable!()).unwrap());
    drop(cache.get::<CacheFull>(20, || Ok(largest())).unwrap());
    assert_eq!(cache.len(), READ_THREADS);
    assert!(
        cache.get::<CacheFull>(10, || Err(CacheFull)).is_err(),
        "10 went"
    );
    drop(cache.get::<CacheFull>(more, || unreachable!()).unwrap());
    assert!(cache.charged() <= INDEX_CACHE);
}

/// The entry of a segment that rolled, with rows that carry a name and a client, of the ids
/// `ids`, and its client bloom `bloom`.
fn carrying(number: u64, ids: (u64, u64), bloom: u8) -> SegmentEntry {
    let mut rows = frame(1, ids, (1_000, 2_000), bloom);
    rows.with_name = rows.rows;
    rows.with_client = rows.rows;
    SegmentEntry::of_sealed(&sealed(number, vec![head(), rows]), number)
}

/// A put of the entry of a segment that the catalog holds takes its place, as after a rewrite
/// that cleared the clients, and a put of the open number makes it sealed. Break: a put keeps
/// an entry that the catalog holds.
#[test]
fn a_put_takes_the_place_of_the_entry_of_its_number_and_ends_the_open_one() {
    let catalog = Catalog::default();
    catalog.put(carrying(1, (1, 10), 0xff));
    let mut cleared = carrying(1, (1, 10), 0);
    cleared.with_client = 0;
    catalog.put(cleared.clone());
    let (entries, _, _) = catalog.entries();
    assert_eq!(entries, [cleared]);
    assert_eq!(catalog.carrying(crate::Column::Client, None).0, 0);
    let open = Place::of_day(1_796_256_000_000, 2).unwrap();
    catalog.opened(2, open);
    assert_eq!(catalog.place_of(2), Some((open, false)));
    catalog.put(carrying(2, (11, 20), 0));
    let sealed_place = catalog.place_of(2).unwrap();
    assert!(sealed_place.1, "sealed");
    assert_eq!(catalog.entries().1, None);
}

/// A restart takes the log of the read of the disk in place of the catalog: an entry that the read
/// does not name goes, each new one comes in, and the open segment is the new one. Break: a
/// restart adds and never takes out.
#[test]
fn a_restart_holds_the_log_of_the_read_alone() {
    let catalog = Catalog::default();
    catalog.put(carrying(1, (1, 10), 0));
    catalog.put(carrying(2, (11, 20), 0));
    let open = Place::of_day(1_796_256_000_000, 4).unwrap();
    catalog.restart(
        [carrying(2, (11, 20), 0), carrying(3, (21, 30), 0)],
        (4, open),
        Uncounted::default(),
    );
    let (entries, held_open, _) = catalog.entries();
    let numbers: Vec<u64> = entries.iter().map(|entry| entry.number).collect();
    assert_eq!(numbers, [2, 3]);
    assert_eq!(held_open, Some((4, open)));
}

/// A restart takes the files that a count does not read in full with its entries, in the same
/// change, in place of those that the catalog held. Break: a restart keeps the files of before.
#[test]
fn a_restart_takes_the_files_that_a_count_does_not_read_with_its_entries() {
    let catalog = Catalog::default();
    catalog.set_uncounted(Uncounted {
        files: 3,
        unlisted: false,
    });
    let open = Place::of_day(1_796_256_000_000, 2).unwrap();
    let after = Uncounted {
        files: 1,
        unlisted: true,
    };
    catalog.restart([carrying(1, (1, 10), 0)], (2, open), after);
    assert_eq!(catalog.entries().2, after);
    assert_eq!(catalog.carrying(crate::Column::Name, Some(2)), (10, after));
}

/// A count of the rows that carry a value takes the entries below the open number of a snapshot
/// alone, each once. Break: the bound takes the entry at the open number too.
#[test]
fn a_count_of_the_catalog_stops_below_the_open_number() {
    let catalog = Catalog::default();
    for number in 1..=3 {
        catalog.put(carrying(number, (number * 10, number * 10 + 4), 0));
    }
    assert_eq!(catalog.carrying(crate::Column::Name, Some(3)).0, 10);
    assert_eq!(catalog.carrying(crate::Column::Name, Some(4)).0, 15);
    assert_eq!(catalog.carrying(crate::Column::Name, None).0, 15);
}

/// The dictionary of the open segment goes with a snapshot only where it is of the segment of the
/// snapshot and holds the names of its last frame: names that stop short of a frame, of another
/// segment, or of no segment, give none, so the reads keep the blooms of those frames. Each part
/// stays as it was published, sorted, and no name is in two parts. Break: give the names
/// whatever the frames.
#[test]
fn the_names_of_the_open_segment_go_only_with_the_frames_that_they_cover() {
    let chunks = |numbers: &[u32]| -> Vec<Arc<[IndexEntry]>> {
        numbers
            .iter()
            .map(|number| Arc::from(vec![frame(*number, (1, 1), (0, 0), 0)]))
            .collect()
    };
    let mut names = OpenNames::opened(4);
    assert!(names.covering(Some(4), &[]).is_some(), "no frame yet");
    names.add(vec!["b.test.".into(), "a.test.".into()], 1);
    let before = names.covering(Some(4), &chunks(&[0, 1])).unwrap();
    names.add(vec!["c.test.".into()], 3);
    assert!(names.covering(Some(4), &chunks(&[0, 1])).is_none());
    assert!(names.covering(Some(4), &chunks(&[0, 1, 2, 3, 4])).is_none());
    assert!(names.covering(Some(5), &chunks(&[0, 1, 2, 3])).is_none());
    assert!(names.covering(None, &chunks(&[0, 1, 2, 3])).is_none());
    let after = names.covering(Some(4), &chunks(&[0, 1, 2, 3])).unwrap();
    assert_eq!(after.len(), 3);
    assert!(after.contains("c.test.") && !before.contains("c.test."));
    assert_eq!(before.parts()[0].get(0), "a.test.");
    assert!(Arc::ptr_eq(&before.parts()[0], &after.parts()[0]));
    assert!(OpenNames::default().covering(None, &[]).is_none());
    let whole = OpenNames::whole(7, &["a.test.", "b.test."], Some(9));
    assert!(whole.covering(Some(7), &chunks(&[9])).is_some());
    assert!(whole.covering(Some(7), &chunks(&[8])).is_none());
}
