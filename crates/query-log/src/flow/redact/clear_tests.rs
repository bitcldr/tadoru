//! The clear of a segment: the fields of each column of the rows at or below the line, the keys
//! of the hourly lists of a purge, the bloom of each frame, and a segment that this build cannot
//! clear, which step 4 deletes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use super::fault_tests::{attach_again, seal_of, step_until_job, synced};
use super::rewrite_tests::{BATCH, cleared, named_rows, sealed, stalled, with_flushes};
use crate::flow::redact::clear::clear_segment;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, taken};
use crate::frame::{self, Before, Body, Job};
use crate::testing::facts;
use crate::{Column, Privacy, QueryRow, Source};

/// A row with each field of each column, and of neither.
pub(super) fn full_row() -> frame::Row<'static> {
    use std::net::IpAddr;
    frame::Row {
        id: 7,
        at: NOW,
        elapsed_us: 120,
        qtype: 1,
        rcode: 0,
        answers: 2,
        source: crate::Source::Cache,
        dnssec: Some(frame::Dnssec::Secure),
        policy: crate::PolicyState::Applied,
        block_origin: Some(crate::BlockOrigin::Baseline),
        kind: crate::Kind::Query,
        authoritative: Some(true),
        extended_errors: Some(vec![3]),
        transport: Some(tadoru_core::Transport::Tcp),
        name: Some("host.example."),
        client: Some(frame::Client {
            address: Some(IpAddr::from([192, 0, 2, 1])),
            name: Some("laptop"),
            group: Some("kids"),
        }),
        via: Some(IpAddr::from([192, 0, 2, 2])),
        upstream: Some("9.9.9.9:853"),
        block_list: Some("list"),
        block_rule: Some("||host.example^"),
        block_name: Some("host.example."),
        chain: Some("a.example. b.example."),
        path: Some("[\"x\"]"),
        block_group: Some("kids"),
    }
}

/// The clear of a column empties each field of that column, and keeps every other field. Break:
/// the clear of the name keeps the upstream.
#[test]
fn the_clear_of_a_column_empties_its_fields_and_keeps_the_rest() {
    let full = full_row();
    let mut name = full.clone();
    assert!(crate::segment::clear_column(&mut name, Column::Name));
    let expected = frame::Row {
        name: None,
        upstream: None,
        block_rule: None,
        block_name: None,
        chain: None,
        path: None,
        ..full.clone()
    };
    assert_eq!(name, expected);
    assert!(!crate::segment::clear_column(&mut name, Column::Name));
    let mut client = full.clone();
    assert!(crate::segment::clear_column(&mut client, Column::Client));
    let expected = frame::Row {
        client: None,
        via: None,
        block_group: None,
        transport: None,
        ..full
    };
    assert_eq!(client, expected);
    assert!(!crate::segment::clear_column(&mut client, Column::Client));
}

/// Each row of each rows frame of `bytes`, by its id, as the text of its `Debug`, with the text of
/// the row with the fields of `column` emptied.
fn rows_of(bytes: &[u8], column: Column) -> Vec<(u64, String, String)> {
    let mut rows = Vec::new();
    let mut at = 0;
    let mut unpacked = Vec::new();
    while let Ok(frame::Read::Valid { header, body }) =
        frame::read(bytes, at, Before::default(), &mut unpacked)
    {
        if let Body::Rows(frame_rows) = &body {
            for row in frame_rows {
                let mut emptied = row.clone();
                crate::segment::clear_column(&mut emptied, column);
                rows.push((row.id, format!("{row:?}"), format!("{emptied:?}")));
            }
        }
        at += header.frame_len();
    }
    rows
}

/// The store and the number in the head of the segment `bytes`.
fn head_of(bytes: &[u8]) -> ([u8; 16], u64) {
    let mut unpacked = Vec::new();
    match frame::read(bytes, 0, Before::default(), &mut unpacked) {
        Ok(frame::Read::Valid {
            body: Body::Head(head),
            ..
        }) => (head.store, head.segment),
        _ => panic!("no head"),
    }
}

/// The clear of a segment with rows below, at and above the line: each row at or below the line
/// loses the fields of the name and keeps every other field, each row above it is kept whole, and
/// the counts are those of the rows at or below the line. Break: no filter of the rows by the
/// line.
#[test]
fn the_clear_of_a_segment_keeps_the_rows_above_the_line() {
    let run = with_flushes(free(), 3);
    let (_, (path, rows, _)) = sealed(&run).into_iter().next().unwrap();
    assert!(rows >= 10, "{rows}");
    let bytes = std::fs::read(run.telemetry().join(&path)).unwrap();
    let before = rows_of(&bytes, Column::Name);
    let line = before[7].0;
    let of = head_of(&bytes);
    let cleared = clear_segment(&path, &bytes, of, line, &[Column::Name], &[]).unwrap();
    let after = rows_of(&cleared.bytes, Column::Name);
    assert_eq!(after.len(), before.len());
    for ((id, whole, emptied), (now_id, now, _)) in before.iter().zip(&after) {
        assert_eq!(id, now_id);
        let expected = if *id <= line { emptied } else { whole };
        assert_eq!(now, expected, "row {id}, line {line}");
    }
    assert_eq!(cleared.name_rows, 8);
    assert_eq!(cleared.client_rows, 0);
}

/// A spread row of `at` with a name and a client.
fn client_row(at: i64, n: u64) -> QueryRow {
    let mut facts = facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(&format!("c{n}.client-row.example.")));
    facts.client = Some(std::net::IpAddr::from([192, 0, 2, (n % 250) as u8 + 1]));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// Send `count` flushes of [`BATCH`] rows with a client at `at`, each synced before the next.
fn client_flushes(run: &Run, count: u64, at: i64) {
    for flush in 0..count {
        let feed = run.flow().feed();
        for n in 0..BATCH {
            feed.record_stamped(client_row(at, flush * BATCH + n));
        }
        taken(run);
        synced(run);
    }
}

/// A run with small segments and rows with a client: two flushes in the hour of [`NOW`], the close
/// of that hour, which puts its hourly lists into the open segment, and three flushes of the next
/// hour. The rows that it sent.
fn with_lists() -> (Run, u64) {
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.start(free());
    run.until_started();
    client_flushes(&run, 2, NOW + 1_000);
    run.step(std::time::Duration::from_secs(3_600));
    run.step_until(
        "the seal of the hour",
        std::time::Duration::from_secs(120),
        |_| seal_of(&run.telemetry(), NOW),
    );
    client_flushes(&run, 3, NOW + HOUR + 1_000);
    (run, 5 * BATCH)
}

/// Ask the clear of `column` with `purge`, and step until step 4 ends for the segments.
fn clear(run: &Run, column: Column, purge: bool) -> Job {
    let at = run.flow().shared().clock.wall_ms();
    run.flow()
        .redact(column, purge, "admin", at, PATIENCE)
        .unwrap();
    step_until_job(run, "the end of step 4", cleared)
}

/// The keys of the names and of the clients in the hourly lists of each segment up to the number
/// `through`, by a raw walk of the files of the log.
fn list_keys(telemetry: &Path, through: u64) -> (Vec<String>, Vec<String>) {
    let (mut names, mut clients) = (Vec::new(), Vec::new());
    let mut heads: Vec<(PathBuf, u64)> = Vec::new();
    super::fault_tests::frames_under(&telemetry.join("log"), &mut |path, body| match body {
        Body::Head(head) => heads.push((path.to_path_buf(), head.segment)),
        Body::HourlyLists(lists) => {
            let number = heads
                .iter()
                .rev()
                .find(|(of, _)| of == path)
                .map(|(_, number)| *number);
            if number.is_some_and(|number| number <= through) {
                let keys = |list: &frame::List<'_>| {
                    list.entries
                        .iter()
                        .map(|e| e.key.to_owned())
                        .collect::<Vec<_>>()
                };
                names.extend(keys(&lists.lists.names));
                names.extend(keys(&lists.lists.blocked));
                clients.extend(keys(&lists.lists.clients));
            }
        }
        _ => {}
    });
    (names, clients)
}

/// A purge of each column takes the keys of that column out of the hourly lists of each segment
/// up to the boundary, and keeps the keys of the other column. A clear with no purge keeps both.
/// Break: no purge of the hourly lists.
#[test]
fn a_purge_takes_the_keys_of_its_column_out_of_the_segments() {
    for (column, purge) in [
        (Column::Name, false),
        (Column::Name, true),
        (Column::Client, true),
    ] {
        let (run, _) = with_lists();
        let job = clear(&run, column, purge);
        let boundary = job.boundary.unwrap();
        let (names, clients) = list_keys(&run.telemetry(), boundary.segment);
        let said = format!("{column:?}, purge {purge}");
        assert_eq!(
            names.is_empty(),
            purge && column == Column::Name,
            "{said}: {names:?}"
        );
        assert_eq!(
            clients.is_empty(),
            purge && column == Column::Client,
            "{said}: {clients:?}"
        );
        assert!(stalled(&run).is_none(), "{said}: {:?}", stalled(&run));
    }
}

/// A clear of the client empties each field of the client of each row up to the line, keeps the
/// names, and counts the rows of the client. Break: the job leaves the client out of its columns.
#[test]
fn a_clear_of_the_client_empties_the_fields_of_the_client() {
    let (run, sent) = with_lists();
    let job = clear(&run, Column::Client, false);
    let boundary = job.boundary.unwrap();
    let mut clients = 0;
    super::fault_tests::frames_under(&run.telemetry().join("log"), &mut |_, body| {
        if let Body::Rows(rows) = body {
            clients += rows
                .iter()
                .filter(|row| row.id <= boundary.line)
                .filter(|row| row.client.is_some() || row.via.is_some() || row.transport.is_some())
                .count();
        }
    });
    assert_eq!(clients, 0);
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), sent);
    let cursor = job.cursor.unwrap();
    assert_eq!((cursor.name_rows, cursor.client_rows), (0, sent));
}

/// Make the first rows frame of the segment at `path` a frame of a later version, with its CRC
/// written again: the head, the trailer and the footer stay, so a start reads it as sealed. The
/// bytes of the frame of a later version.
pub(super) fn later_rows(path: &Path) -> Vec<u8> {
    let mut bytes = std::fs::read(path).unwrap();
    let mut at = 0;
    let (at, len) = loop {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, .. }) =
            frame::read(&bytes, at, Before::default(), &mut unpacked)
        else {
            panic!("no rows frame in {}", path.display());
        };
        if header.kind == frame::Kind::Rows {
            break (at, header.frame_len());
        }
        at += header.frame_len();
    };
    bytes[at + 6] = 2;
    let crc = frame::crc_for(&bytes[at..at + len]).unwrap();
    bytes[at + frame::CRC_AT..at + frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(path, &bytes).unwrap();
    bytes[at..at + len].to_vec()
}

/// The files under `log/` of `telemetry` whose raw bytes hold `frame`, by a raw walk.
fn holding(telemetry: &Path, frame: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut walk = vec![telemetry.join("log")];
    while let Some(folder) = walk.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
            } else if std::fs::read(&path)
                .is_ok_and(|bytes| bytes.windows(frame.len()).any(|at| at == frame))
            {
                found.push(path);
            }
        }
    }
    found
}

/// A run with `flushes` flushes, and a sealed segment with rows whose first rows frame is of a
/// later version, put in while the run was stopped, with `before` run on the stopped run: the
/// run, started again, the path and the number of the segment, and the bytes of the frame.
fn with_later(flushes: u32, before: impl FnOnce(&Run)) -> (Run, String, u64, Vec<u8>) {
    let mut run = with_flushes(free(), flushes);
    let (number, (path, _, _)) = sealed(&run)
        .into_iter()
        .filter(|(_, known)| known.1 > 0)
        .nth(1)
        .unwrap();
    assert!(run.stop());
    let later = later_rows(&run.telemetry().join(&path));
    before(&run);
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    assert!(
        sealed(&run).contains_key(&number),
        "the start reads it as sealed"
    );
    (run, path, number, later)
}

/// A sealed segment up to the boundary holds a rows frame of a later version, which this build
/// cannot clear. Step 4 deletes it in its turn: after step 4, a raw walk of the log finds the
/// frame nowhere. The same holds after a cut at each state of the job file and of the files of the
/// log from the boundary on, and after a stop and a start. Breaks: pass the segment with no
/// delete, and move the cursor past it before the delete.
#[test]
fn a_segment_of_a_later_version_is_deleted_in_step_4() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::durable::images::Entry;

    let (mut run, path, number, later) = with_later(8, |_| {});
    let from = Arc::new(AtomicUsize::new(usize::MAX));
    run.flow().shared().redaction_hooks.after_boundary.set({
        let (recorder, from) = (Arc::clone(&run.recorder), Arc::clone(&from));
        move || from.store(recorder.mark(), Ordering::Release)
    });
    let job = clear(&run, Column::Name, false);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert!(job.boundary.unwrap().segment >= number);
    assert_eq!(holding(&run.telemetry(), &later), Vec::<PathBuf>::new());
    assert!(!sealed(&run).contains_key(&number));
    assert!(job.deleted.contains(&path), "{:?}", job.deleted);
    let from = from.load(Ordering::Acquire);
    assert_ne!(from, usize::MAX);
    let mut seen = std::collections::BTreeSet::new();
    let mut images = 0;
    run.recorder.each_image(from, &mut |image| {
        let Some(bytes) = image.file(&format!("telemetry/{}", super::JOB_FILE)) else {
            return;
        };
        let super::Found::Job(at_cut) = super::job_of(bytes) else {
            return;
        };
        // A cut whose job file and files of the log are those of an image seen before gives the
        // same step 4. A start deletes each `.new` before it reads a segment, and before that takes
        // its name and its blocks alone, so the images of a `.new` of as many blocks are one cut.
        let key: Vec<_> = image
            .tree()
            .iter()
            .filter(|(at, _)| at.starts_with("telemetry/log/") || at.ends_with(super::JOB_FILE))
            .map(|(at, entry)| {
                let entry = match entry {
                    Entry::File(bytes) if at.ends_with(".new") => {
                        Entry::File(vec![0; bytes.len().div_ceil(4096)].into())
                    }
                    entry => entry.clone(),
                };
                (at.clone(), entry)
            })
            .collect();
        if at_cut.boundary.is_none() || !seen.insert(key) {
            return;
        }
        images += 1;
        let mut cut = Run::new();
        cut.size_bound = run.size_bound;
        image.write_to(cut.root.path()).unwrap();
        attach_again(&mut cut);
        cut.start(free());
        cut.until_started();
        let job = step_until_job(&cut, "the end of step 4", cleared);
        let said = format!("{}: the job at the cut {at_cut:?}", image.describe());
        assert!(stalled(&cut).is_none(), "{said}: {:?}", stalled(&cut));
        assert_eq!(
            holding(&cut.telemetry(), &later),
            Vec::<PathBuf>::new(),
            "{said}"
        );
        assert!(!sealed(&cut).contains_key(&number), "{said}");
        assert_eq!(
            job.deleted.iter().filter(|listed| **listed == path).count(),
            1,
            "{said}"
        );
    });
    assert!(images > 0);
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert_eq!(holding(&run.telemetry(), &later), Vec::<PathBuf>::new());
    assert_eq!(
        job.deleted.iter().filter(|listed| **listed == path).count(),
        1
    );
}

/// Step 1 fills the list of the deleted names with 300 files of `set-aside/`, so the list ends
/// in a count. Then step 4 finds a segment with a frame of a later version: it is gone after step
/// 4 all the same, as no step rests on the list, and the count of step 4 holds it. Break: pass the
/// segment with no delete.
#[test]
fn a_segment_of_a_later_version_goes_with_a_full_list_of_names() {
    let (run, path, number, later) = with_later(8, |run| {
        let aside = run.telemetry().join("set-aside");
        std::fs::create_dir_all(&aside).unwrap();
        for n in 0..300 {
            std::fs::write(aside.join(format!("f{n:03}")), b"raw rows").unwrap();
        }
    });
    let job = clear(&run, Column::Name, false);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert_eq!(job.deleted.len(), 256, "{:?}", job.deleted);
    assert_eq!(
        job.deleted[254..],
        ["+46".to_owned(), format!("+1@4:s{number}")],
        "{:?}",
        job.deleted
    );
    assert!(!job.deleted.contains(&path));
    assert!(job.boundary.unwrap().segment >= number);
    assert_eq!(holding(&run.telemetry(), &later), Vec::<PathBuf>::new());
    assert!(!run.telemetry().join(&path).exists());
    assert!(!sealed(&run).contains_key(&number));
}

/// A new file takes the path of a segment of a later version before its delete in step 4: the
/// new file stays as it is, and the segment counts as done. Break: the delete with no check of
/// the path.
#[test]
fn a_new_file_at_the_path_of_a_later_segment_keeps_its_bytes() {
    let (run, path, number, later) = with_later(8, |_| {});
    let full = run.telemetry().join(&path);
    let other = b"a file that took the path".to_vec();
    run.flow().shared().redaction_hooks.before_remove.set({
        let (full, other) = (full.clone(), other.clone());
        move || {
            std::fs::remove_file(&full).unwrap();
            std::fs::write(&full, &other).unwrap();
        }
    });
    let job = clear(&run, Column::Name, false);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert_eq!(std::fs::read(&full).unwrap(), other, "segment {number}");
    assert_eq!(holding(&run.telemetry(), &later), Vec::<PathBuf>::new());
    assert!(job.boundary.unwrap().segment >= number);
}
