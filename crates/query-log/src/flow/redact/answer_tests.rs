//! Cuts of the power around the seal of a job and just after its answer, for each column, with
//! and without a purge. Each crash image starts again beside a state of the part that is valid at
//! its cut, and the job ends clean: no file holds a value that it cleared, the rows after its line
//! keep theirs, and the hour of its request counts each of its questions.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rusqlite::Connection;

use super::fault_tests::{attach_again, frames_under, step_until_job, synced};
use super::finish_tests::{client_of, client_row, open_gate, part_file, until_done};
use super::rewrite_tests::cleared;
use super::split_tests::settled;
use super::walk_tests::{Cleared, Needles, walk};
use super::{Ticket, job_of};
use crate::Column;
use crate::durable::images::Image;
use crate::flow::testing::{HOUR, NOW, Run, free, taken};
use crate::frame::{self, Body, Phase};
use crate::rollup::hour_of;

/// The rows of the fixture before the request, which the job clears.
const BEFORE: std::ops::Range<u64> = 10..18;

/// The rows that wait in the queue at the request, which the job clears too.
const QUEUED: std::ops::Range<u64> = 18..20;

/// The rows after the line of the job, which keep their values.
const AFTER: std::ops::Range<u64> = 50..52;

/// Copy the part at `from` to `to` as SQLite holds it now, with what waits in its `-wal`.
fn copy_part(from: &Path, to: &Path) {
    let _ = std::fs::remove_file(to);
    Connection::open(from)
        .unwrap()
        .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
        .unwrap();
}

/// Put the bytes `copy` in place of the state file `part`, with no side file.
fn put_part(copy: &[u8], part: &Path) {
    for side in ["-wal", "-shm"] {
        let mut path = part.as_os_str().to_owned();
        path.push(side);
        let _ = std::fs::remove_file(path);
    }
    std::fs::write(part, copy).unwrap();
}

/// The values of `column` of the rows `numbers` of [`client_row`].
fn needles(column: Column, numbers: impl IntoIterator<Item = u64>) -> Needles {
    let mut needles = Needles::default();
    for n in numbers {
        let (client, name, group, via) = client_of(n);
        match column {
            Column::Name => needles.names.push(format!("host-{n}.example.")),
            Column::Client => {
                needles.addresses.extend([client, via]);
                needles.client_texts.extend([name, group]);
            }
        }
    }
    needles
}

/// The keys of `column` of the hourly lists of `hour` under `telemetry`.
fn hourly_keys(telemetry: &Path, hour: i64, column: Column) -> Vec<String> {
    let mut keys = Vec::new();
    for folder in ["log", "rollups"] {
        frames_under(&telemetry.join(folder), &mut |_, body| {
            if let Body::HourlyLists(lists) = body
                && lists.hour == hour
            {
                let list = match column {
                    Column::Name => &lists.lists.names,
                    Column::Client => &lists.lists.clients,
                };
                keys.extend(list.entries.iter().map(|entry| entry.key.to_owned()));
            }
        });
    }
    keys
}

/// The questions of each seal of `hour` under `telemetry` added up, and the most devices of one.
fn hour_totals(telemetry: &Path, hour: i64) -> (u64, u64) {
    let mut totals = (0, 0);
    frames_under(&telemetry.join("rollups"), &mut |_, body| {
        if let Body::Seal(seal) = body
            && seal.hour == hour
            && seal.hours == 1
        {
            totals.0 += seal.counters.queries;
            totals.1 = totals.1.max(seal.devices);
        }
    });
    totals
}

/// The key of `column` of the row `n` of [`client_row`] in a list.
fn key_of(column: Column, n: u64) -> String {
    match column {
        Column::Name => format!("host-{n}.example."),
        Column::Client => client_of(n).0.to_string(),
    }
}

/// A started run with the rows [`BEFORE`] at [`NOW`], synced, and the rows [`QUEUED`] in the
/// queue with no sync. With `daily`, the rows before the request split across the end of the
/// day of [`NOW`], so the month file holds the daily lists of that day.
fn fixture(daily: bool) -> Run {
    let mut run = Run::new();
    run.start(free());
    run.until_started();
    let feed = run.flow().feed();
    let split = if daily { 14 } else { BEFORE.end };
    for n in BEFORE.start..split {
        feed.record_stamped(client_row(n, NOW));
    }
    taken(&run);
    synced(&run);
    if daily {
        run.step(Duration::from_secs(15 * 3_600));
        run.step_until(
            "the daily lists of the day",
            Duration::from_secs(120),
            |_| {
                let mut found = false;
                frames_under(&run.telemetry().join("rollups"), &mut |_, body| {
                    found |= matches!(body, Body::DailyLists(_));
                });
                found
            },
        );
        let at = run.flow().shared().clock.wall_ms();
        let feed = run.flow().feed();
        for n in split..BEFORE.end {
            feed.record_stamped(client_row(n, at));
        }
        taken(&run);
        synced(&run);
    }
    let at = run.flow().shared().clock.wall_ms();
    let feed = run.flow().feed();
    for n in QUEUED {
        feed.record_stamped(client_row(n, at));
    }
    run
}

/// Start a new run on `image` at the wall time `wall`, beside the part `part`, and let the job
/// of `ticket` end.
fn start_on(image: &Image, wall: i64, part: &[u8], ticket: Ticket) -> Run {
    let mut cut = Run::new();
    cut.clock = crate::flow::clock::Manual::at(wall);
    image.write_to(cut.root.path()).unwrap();
    put_part(part, &cut.state_file());
    attach_again(&mut cut);
    cut.start(free());
    cut.until_started();
    open_gate(&cut);
    until_done(&cut, ticket);
    cut
}

/// The key of the tree of `image`, so that two images with the same files start once.
fn key(image: &Image) -> Vec<(String, crate::durable::images::Entry)> {
    image
        .tree()
        .iter()
        .map(|(path, entry)| (path.clone(), entry.clone()))
        .collect()
}

/// The other column.
fn other(column: Column) -> Column {
    match column {
        Column::Name => Column::Client,
        Column::Client => Column::Name,
    }
}

/// The seals of one hour of `hour` under the folder of the month files `rollups`: the
/// questions, the devices, whether it is early, and its early parts.
fn seals_of(rollups: &Path, hour: i64) -> Vec<(u64, u64, bool, u8)> {
    let mut seals = Vec::new();
    frames_under(rollups, &mut |_, body| {
        if let Body::Seal(seal) = body
            && seal.hour == hour
            && seal.hours == 1
        {
            seals.push((
                seal.counters.queries,
                seal.devices,
                seal.early,
                seal.early_parts,
            ));
        }
    });
    seals
}

/// The seals of one hour of `hour` in the month file at `path`, as [`seals_of`] gives them.
fn seals_in(path: &Path, hour: i64) -> Vec<(u64, u64, bool, u8)> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let (mut at, mut seals, mut unpacked) = (0, Vec::new(), Vec::new());
    while let Ok(frame::Read::Valid { header, body }) =
        frame::read(&bytes, at, frame::Before::default(), &mut unpacked)
    {
        if let Body::Seal(seal) = &body
            && seal.hour == hour
            && seal.hours == 1
        {
            seals.push((
                seal.counters.queries,
                seal.devices,
                seal.early,
                seal.early_parts,
            ));
        }
        at += header.frame_len();
    }
    seals
}

/// Whether a segment under `log` holds a row up to `line` with no field of `column`: step 4
/// wrote it again.
fn holds_a_cleared_row(log: &Path, column: Column, line: u64) -> bool {
    let mut found = false;
    frames_under(log, &mut |_, body| {
        if let Body::Rows(rows) = body {
            found |= rows.iter().any(|row| {
                row.id <= line
                    && match column {
                        Column::Name => row.name.is_none(),
                        Column::Client => row.client.is_none(),
                    }
            });
        }
    });
    found
}

/// A record of a job of `column`, with `purge`, across the early seal of the hour of its request.
struct SealCuts {
    column: Column,
    purge: bool,
    ticket: Ticket,
    /// The time of the start of each image.
    wall: i64,
    /// The bytes of the part of before the request.
    part: Vec<u8>,
    /// The images, by what they say, that hold an early seal of the hour.
    early: std::collections::BTreeSet<String>,
    images: Vec<Image>,
}

/// A cut of the power at each disk operation from the end of the write of the boundary of a job
/// of `column` with `purge` to the end of its step 4, across the seal of the hour of its request
/// at step 3.8 and the sync of that seal, and with a purge the rewrite of the month file that
/// holds that seal. The window holds the write of the seal, its sync, and with a purge the
/// rename of that month file. Before each start, an image whose job is past step 3.8, or whose
/// segments up to the line hold a row written again, holds the early seal of the hour with each
/// of its questions and devices. Each image then starts again beside the part of before the
/// request, which no commit of the window changes, and the job ends. No file holds a value of the
/// rows before the request, those of the queue among them. Then the hour of the request closes:
/// with its early seal and the seal of its close, it counts each of its questions and as many
/// devices as its rows have clients, its close names its early part, and its hourly lists hold
/// the key of each row in each column that the job does not purge. Breaks: the append of a seal
/// to its month file is not synced; a start counts into the open hour again the frames that its
/// last early seal covers; a purge takes the keys of the other column out of the hour too; a
/// start that finds an early seal last on the disk counts no early part.
fn around_the_seal(column: Column, purge: bool) -> SealCuts {
    let run = fixture(false);
    let at = run.flow().shared().clock.wall_ms();
    let hour = hour_of(at);
    let (year, month) = crate::rollup::month_of(at);
    let month_file = format!("telemetry/{}", crate::rollup::month_path(year, month));
    let month_number = u64::try_from(i64::from(year) * 12 + i64::from(month) - 1).unwrap();
    let pre = run.root.path().join("pre.sqlite");
    copy_part(&part_file(&run), &pre);
    let from = Arc::new(AtomicUsize::new(usize::MAX));
    run.flow().shared().redaction_hooks.after_boundary.set({
        let (recorder, from) = (Arc::clone(&run.recorder), Arc::clone(&from));
        move || from.store(recorder.mark(), Ordering::Release)
    });
    let ticket = run
        .flow()
        .redact(column, purge, "admin", at, crate::flow::testing::PATIENCE)
        .unwrap();
    // With a purge, step 4 ends where the month file of the hour is written again too.
    let job = step_until_job(&run, "the end of step 4", |job| {
        cleared(job)
            && (!purge
                || job.cursor.is_some_and(|cursor| {
                    cursor.phase == Phase::Months && cursor.number == month_number
                }))
    });
    settled(&run);
    let to = run.recorder.mark();
    let wall = run.flow().shared().clock.wall_ms();
    let from = from.load(Ordering::Acquire);
    assert_ne!(from, usize::MAX);
    let line = job.boundary.unwrap().line;
    let count = BEFORE.chain(QUEUED).count() as u64;
    // First each image as the cut left it, before any start: a start counts the hour again from
    // the rows, which can hide a seal that the cut lost.
    let mut early_on_disk = std::collections::BTreeMap::new();
    run.recorder.each_image_to(from, to, &mut |image| {
        if early_on_disk.contains_key(&key(image)) {
            return;
        }
        let said = format!("{column:?}, purge {purge}, {}", image.describe());
        let before = tempfile::tempdir().unwrap();
        image.write_to(before.path()).unwrap();
        let telemetry = before.path().join("telemetry");
        let past = image
            .file(&format!("telemetry/{}", super::JOB_FILE))
            .is_some_and(|bytes| match job_of(bytes) {
                super::Found::Job(job) => {
                    job.cursor.is_some()
                        || job.in_work.is_some()
                        || job.boundary.is_some_and(|b| b.due.is_none())
                }
                super::Found::None | super::Found::Unreadable => false,
            });
        // The month file alone: a start deletes a `.new` that a rewrite left.
        let early_before = seals_in(&before.path().join(&month_file), hour);
        if past || holds_a_cleared_row(&telemetry.join("log"), column, line) {
            assert!(
                early_before
                    .iter()
                    .any(|seal| (seal.0, seal.1, seal.2) == (count, count, true)),
                "{said}: no early seal of the hour with ({count}, {count}) before the start, \
                 past step 3.8 {past}: {early_before:?}"
            );
        }
        early_on_disk.insert(key(image), early_before.iter().any(|seal| seal.2));
    });
    let lines = run.recorder.lines(from);
    let lines = &lines[..to - from];
    let sealed = lines
        .iter()
        .position(|one| one.starts_with(&format!("write {month_file} ")))
        .unwrap_or_else(|| panic!("no write of the seal: {lines:#?}"));
    assert!(
        lines[sealed..]
            .iter()
            .any(|one| *one == format!("fdatasync {month_file}")),
        "no sync of the seal: {lines:#?}"
    );
    if purge {
        assert!(
            lines
                .iter()
                .any(|one| one.starts_with(&format!("rename {month_file}.new "))),
            "no rename of the month file: {lines:#?}"
        );
    }
    let (mut images, mut seen) = (Vec::new(), std::collections::BTreeSet::new());
    let mut starts = std::collections::BTreeSet::new();
    run.recorder.each_image_to(from, to, &mut |image| {
        if !seen.insert(key(image)) {
            return;
        }
        // An image that a start cannot tell from one before it runs no start. The image that lost
        // no op of its cut runs one all the same, so each `.new` stands once with all its bytes,
        // which the walk for the values reads if the job leaves it.
        let lost = image.describe().contains("; ");
        if starts.insert(image.as_a_start_reads()) || !lost {
            images.push(image.clone());
        }
    });
    let early = images
        .iter()
        .filter(|image| early_on_disk[&key(image)])
        .map(|image| image.describe().to_owned())
        .collect();
    SealCuts {
        column,
        purge,
        ticket,
        wall,
        part: std::fs::read(&pre).unwrap(),
        early,
        images,
    }
}

/// The start on `image` of a record of [`around_the_seal`], to the close of the hour of its request.
fn keeps_its_counts(cuts: &SealCuts, image: &Image) {
    let (column, purge, wall) = (cuts.column, cuts.purge, cuts.wall);
    let hour = hour_of(wall);
    let numbers: Vec<u64> = BEFORE.chain(QUEUED).collect();
    let count = numbers.len() as u64;
    let cleared_of = Cleared {
        line: u64::MAX,
        rows: vec![column],
        lists: if purge { vec![column] } else { Vec::new() },
        through: Some(u64::MAX),
    };
    let kept = if purge {
        vec![other(column)]
    } else {
        vec![column, other(column)]
    };
    let said = format!("{column:?}, purge {purge}, {}", image.describe());
    let on_disk = cuts.early.contains(image.describe());
    let cut = start_on(image, wall, &cuts.part, cuts.ticket);
    let found = walk(
        cut.root.path(),
        &needles(column, numbers.clone()),
        &cleared_of,
    )
    .found;
    assert!(found.is_empty(), "{said}: {found:#?}");
    cut.step(Duration::from_millis(
        u64::try_from(hour + HOUR - wall).unwrap() + 60_000,
    ));
    // The bound of the clock, 200 s, comes before the bound of real time.
    let rollups = cut.telemetry().join("rollups");
    cut.step_until(
        &format!("{said}: the close of the hour"),
        Duration::from_secs(200),
        |_| seals_of(&rollups, hour).iter().any(|seal| !seal.2),
    );
    assert_eq!(
        hour_totals(&cut.telemetry(), hour),
        (count, count),
        "{said}: {:?}",
        seals_of(&rollups, hour)
    );
    // The close names its early part: one that this run wrote, or one that the start found
    // last on the disk, whose count it cannot know.
    let parts = if on_disk {
        crate::frame::UNKNOWN_PARTS
    } else {
        1
    };
    let closes: Vec<u8> = seals_of(&rollups, hour)
        .iter()
        .filter(|seal| !seal.2)
        .map(|seal| seal.3)
        .collect();
    assert_eq!(closes, [parts], "{said}");
    for column in &kept {
        let keys = hourly_keys(&cut.telemetry(), hour, *column);
        for n in &numbers {
            assert!(
                keys.contains(&key_of(*column, *n)),
                "{said}: {column:?} {n} not in {keys:?}"
            );
        }
    }
}

/// A cut of the power at each disk operation from the publish of the answer of a job of `column`
/// with `purge` to the answer itself, the image at the answer included. The rows before the
/// request split across the end of a day, so the month file holds daily lists, and two rows come
/// after the line, synced before the answer. Each image holds no value that the job cleared
/// before it starts again, beside the copy of the part of after the record, and none after: the
/// answer stands. The rows after the line keep their values. Breaks: the rename of a segment
/// that step 4 wrote again is not synced; the rename of a month file that step 4 wrote again is
/// not synced; the delete of the job file is not synced; step 4 clears the rows past the line
/// too.
fn cut_after_the_answer(column: Column, purge: bool) {
    let run = fixture(true);
    let at = run.flow().shared().clock.wall_ms();
    let ticket = run
        .flow()
        .redact(column, purge, "admin", at, crate::flow::testing::PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    let boundary = job.boundary.unwrap();
    let feed = run.flow().feed();
    for n in AFTER {
        feed.record_stamped(client_row(n, at));
    }
    taken(&run);
    synced(&run);
    step_until_job(&run, "the end of step 4", cleared);
    let part = part_file(&run);
    let post = run.root.path().join("post.sqlite");
    crate::part::hooks::around_record(&part, || {}, {
        let (part, post) = (part.clone(), post.clone());
        let recorder = Arc::clone(&run.recorder);
        move || {
            recorder.commit("record");
            copy_part(&part, &post);
        }
    });
    let from = Arc::new(AtomicUsize::new(usize::MAX));
    run.flow().shared().redaction_hooks.before_publish.set({
        let (recorder, from) = (Arc::clone(&run.recorder), Arc::clone(&from));
        move || from.store(recorder.mark(), Ordering::Release)
    });
    open_gate(&run);
    until_done(&run, ticket);
    let to = run.recorder.mark();
    let from = from.load(Ordering::Acquire);
    assert_ne!(from, usize::MAX);
    let post = std::fs::read(&post).expect("no copy of the part after the record");
    let wall = run.flow().shared().clock.wall_ms();
    let cleared_of = Cleared {
        line: boundary.line,
        rows: vec![column],
        lists: if purge { vec![column] } else { Vec::new() },
        through: Some(boundary.segment),
    };
    let needles = needles(column, BEFORE.chain(QUEUED));
    let (mut images, mut seen) = (0, std::collections::BTreeSet::new());
    run.recorder.each_image_to(from, to, &mut |image| {
        if !seen.insert(key(image)) {
            return;
        }
        images += 1;
        let said = format!("{column:?}, purge {purge}, {}", image.describe());
        // The image as the cut left it, before any start.
        let before = tempfile::tempdir().unwrap();
        image.write_to(before.path()).unwrap();
        put_part(&post, &before.path().join(sqlite_base::part::FILE));
        let found = walk(before.path(), &needles, &cleared_of).found;
        assert!(found.is_empty(), "{said}, before the start: {found:#?}");
        if let Some(bytes) = image.file(&format!("telemetry/{}", super::JOB_FILE)) {
            assert!(
                !matches!(job_of(bytes), super::Found::Job(job) if job.id == ticket.job),
                "{said}: the job file of the job that answered"
            );
        }
        let cut = start_on(image, wall, &post, ticket);
        let found = walk(cut.root.path(), &needles, &cleared_of).found;
        assert!(found.is_empty(), "{said}, after the start: {found:#?}");
        let walked = super::split_tests::walk(&cut, column, boundary.line);
        assert!(walked.kept.is_empty(), "{said}: {:?}", walked.kept);
        assert_eq!(
            walked.carrying,
            AFTER.count() as u64,
            "{said}: the rows after the line"
        );
    });
    assert!(images > 0, "no image checked");
}

crate::shares::shares! {
    /// [`around_the_seal`] for a clear of the names.
    a_cut_around_the_seal_of_a_clear_of_the_names_keeps_its_counts: SealCuts = around_the_seal(Column::Name, false), keeps_its_counts;
    share_1 share_2
}

crate::shares::shares! {
    /// [`around_the_seal`] for a purge of the names.
    a_cut_around_the_seal_of_a_purge_of_the_names_keeps_its_counts: SealCuts = around_the_seal(Column::Name, true), keeps_its_counts;
    share_1 share_2
}

crate::shares::shares! {
    /// [`around_the_seal`] for a clear of the clients.
    a_cut_around_the_seal_of_a_clear_of_the_clients_keeps_its_counts: SealCuts = around_the_seal(Column::Client, false), keeps_its_counts;
    share_1 share_2 share_3 share_4
}

crate::shares::shares! {
    /// [`around_the_seal`] for a purge of the clients.
    a_cut_around_the_seal_of_a_purge_of_the_clients_keeps_its_counts: SealCuts = around_the_seal(Column::Client, true), keeps_its_counts;
    share_1 share_2 share_3 share_4
}

/// [`cut_after_the_answer`] for a clear of the names.
#[test]
fn a_cut_after_the_answer_of_a_clear_of_the_names_brings_no_name_back() {
    cut_after_the_answer(Column::Name, false);
}

/// [`cut_after_the_answer`] for a purge of the names.
#[test]
fn a_cut_after_the_answer_of_a_purge_of_the_names_brings_no_name_back() {
    cut_after_the_answer(Column::Name, true);
}

/// [`cut_after_the_answer`] for a clear of the clients.
#[test]
fn a_cut_after_the_answer_of_a_clear_of_the_clients_brings_no_client_back() {
    cut_after_the_answer(Column::Client, false);
}

/// [`cut_after_the_answer`] for a purge of the clients.
#[test]
fn a_cut_after_the_answer_of_a_purge_of_the_clients_brings_no_client_back() {
    cut_after_the_answer(Column::Client, true);
}
