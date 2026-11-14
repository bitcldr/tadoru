//! The claims of the lines of the queue of `log-file`, which the worker settles once with the
//! outcome of each write, and the commands Open and Closed of a revision (task 11b, reviews
//! LF11-P-002, LF11-P-007 and LF11-P-008).

use std::num::NonZeroU32;

use super::*;
use crate::logging::pipe::Counted;

fn limits(bytes: u64, days: u32) -> Limits {
    Limits {
        bytes,
        days: NonZeroU32::new(days).unwrap(),
    }
}

impl Sink {
    /// Send `text` with its line end as a line of the pipe, with its claim in `counted`.
    fn claimed(&self, counted: &Counted, text: &str) {
        self.sender
            .send(FileItem::Line(Lined::Shared(
                counted.share(&format!("{text}\n")),
            )))
            .unwrap();
    }

    /// Wait until the worker took every item sent so far and waits for the next, so its closes
    /// at an empty queue are done.
    fn settled(&self, idled: &mpsc::Receiver<u64>, items: u64) {
        let deadline = Instant::now() + BOUND;
        while idled
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("the worker waits for an item")
            < items
        {}
    }
}

fn no_claim_left(counted: &Counted) {
    assert_eq!(counted.reserved(), 0, "every byte went back");
    assert_eq!(counted.queued(), 0, "every line left the count");
}

/// Each line settles once: written with no reason, a failed write and a refused day as
/// `file_write_failed`, a stop of the cap as `file_full`, and a panic in the write as
/// `writer_gone`. Every claim gives its bytes back. Breaks: a refused day that counts nothing; a
/// stop of the cap counted as a failed write.
#[test]
fn each_outcome_settles_its_claim_once() {
    let counted = Counted::new();
    let sink = sink();
    sink.claimed(&counted, "written");
    assert!(sink.barrier());
    sink.hooks.script([Step::Fail]);
    sink.claimed(&counted, "failed");
    assert!(!sink.barrier());
    sink.limits(limits(1, 3650));
    sink.claimed(&counted, "full");
    assert!(!sink.barrier());
    assert_eq!(counted.lost(Loss::FileWriteFailed), 1);
    assert_eq!(counted.lost(Loss::FileFull), 1);
    assert_eq!(counted.lost(Loss::WriterGone), 0);
    no_claim_left(&counted);

    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("target");
    std::fs::write(&target, "target\n").unwrap();
    let refused = sink_with(
        move |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::os::unix::fs::symlink(&target, root.join("logs").join(named(19_000))).unwrap();
        },
        Hooks::default(),
    );
    let counted = Counted::new();
    refused.claimed(&counted, "refused");
    assert!(!refused.barrier());
    assert_eq!(counted.lost(Loss::FileWriteFailed), 1);
    no_claim_left(&counted);

    let (ended, worker_ended) = mpsc::channel();
    let hooks = Hooks::default();
    *hooks.ended.lock().unwrap() = Some(ended);
    let panics = sink_with(|_| {}, hooks);
    let (entered, in_write) = mpsc::channel();
    let (release, released) = mpsc::channel();
    panics.hooks.script([Step::Panic {
        entered,
        release: released,
    }]);
    let counted = Counted::new();
    panics.claimed(&counted, "panics");
    in_write
        .recv_timeout(BOUND)
        .expect("the worker entered the write");
    panics.claimed(&counted, "queued");
    release.send(()).unwrap();
    worker_ended.recv_timeout(BOUND).expect("the worker ended");
    let began = Instant::now();
    while !panics.worker.handle.is_finished() {
        assert!(began.elapsed() < BOUND, "the thread did not end");
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(panics);
    assert_eq!(counted.lost(Loss::WriterGone), 2);
    no_claim_left(&counted);
}

/// A Closed that the worker reads ahead of a line sent before it still writes that line, then
/// lets go of the file and the directory once the queue is empty (review LF11-P-002). The latest
/// wish of the cell is Closed when the worker reads one Command item, so one close goes with the
/// item and a second one goes at the empty queue after the line that was before. Break: a close
/// at the command alone, with no close at the empty queue.
#[test]
fn a_close_writes_the_lines_before_it_then_closes() {
    let hooks = Hooks::default();
    let (idle, idled) = mpsc::channel();
    *hooks.idle.lock().unwrap() = Some(idle);
    let sink = sink_with(|_| {}, hooks);
    sink.line("open with a line");
    sink.command(Wish::Closed { kept: None });
    sink.line("before the close");
    assert!(sink.barrier());
    assert_eq!(sink.read(19_000), "open with a line\nbefore the close\n");
    sink.settled(&idled, 4);
    let closes = sink.hooks.closes.lock().unwrap().clone();
    assert_eq!(
        closes,
        [true, true],
        "at the command, and again at the empty queue"
    );
}

/// A write that failed before a close still fails the next barrier (review LF11-P-007). Break: a
/// close that drops the failure of the held file.
#[test]
fn a_failed_write_before_a_close_fails_the_next_barrier() {
    let sink = sink();
    sink.line("first");
    assert!(sink.barrier());
    sink.hooks.script([Step::Fail]);
    sink.line("fails");
    sink.command(Wish::Closed { kept: None });
    assert!(!sink.barrier());
    assert!(sink.barrier(), "said once");
}

/// A day refused for a link at its name opens again at the next revision with the same limits,
/// once the link is gone (review LF11-P-007). Break: an Open that keeps the refusal of the day.
#[test]
fn a_repaired_file_opens_at_an_unchanged_revision() {
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("target");
    std::fs::write(&target, "target\n").unwrap();
    let kept = target.clone();
    let sink = sink_with(
        move |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::os::unix::fs::symlink(&target, root.join("logs").join(named(19_000))).unwrap();
        },
        Hooks::default(),
    );
    sink.line("refused");
    assert!(!sink.barrier());
    std::fs::remove_file(sink.logs().join(named(19_000))).unwrap();
    sink.line("still refused");
    assert!(!sink.barrier());
    sink.limits(super::WIDE);
    sink.line("repaired");
    assert!(sink.barrier());
    assert_eq!(sink.read(19_000), "repaired\n");
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), "target\n");
}

/// The days that this run wrote survive a close and an Open, so a clock that jumps ahead after them
/// keeps the file of this run (decision 542, review LF11-P-007). Break: a close that starts the
/// room again.
#[test]
fn the_days_of_this_run_survive_a_close() {
    let hooks = Hooks::default();
    let sink = sink_at(|_| {}, hooks, 0, limits(1 << 30, 7));
    sink.line("in 1970");
    assert!(sink.barrier());
    sink.command(Wish::Closed { kept: None });
    assert!(sink.barrier());
    // Clock moves to day 10 while off, so a later prune counts from day 10.
    sink.day(10);
    sink.limits(limits(1 << 30, 7));
    sink.line("day 10");
    assert!(sink.barrier());
    // Now the days of this run must keep day 0: new limits with days = 3 would prune day 0
    // without written_by_run.
    sink.limits(limits(1 << 30, 3));
    assert!(sink.barrier());
    assert_eq!(sink.read(0), "in 1970\n");
    assert_eq!(sink.read(10), "day 10\n");
}

/// A Closed that coalesces with an unread Open keeps the Open's limits, so the queued lines
/// before the close see them (decision 550, review LF11-002). The worker starts with a cap too
/// small for the queued line, a wider Open and a line go into the queue, then an Off coalesces
/// into Closed. The worker reads Closed { kept: Some(wider) }, applies the limits, writes the
/// line, then closes. Break: a Closed that drops the kept limits.
#[test]
fn a_closed_with_kept_limits_lets_the_queued_line_through() {
    let hooks = Hooks::default();
    let (idle, idled) = mpsc::channel();
    *hooks.idle.lock().unwrap() = Some(idle);
    let (entered, in_write) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let narrow = limits(32, 3650);
    let wider = limits(1 << 30, 3650);
    let sink = sink_at(|_| {}, hooks, 19_000, narrow);
    // The worker stalls inside the write of the first line, so the coalesce below is done before
    // it reads the command item (review LF11-C-003).
    sink.hooks.script([Step::Stall {
        entered,
        release: released,
    }]);
    // One line fills the file to the narrow cap, so a second one past the cap would be refused as
    // file_full without the kept limits.
    sink.line("111111111111111111111111111111");
    in_write
        .recv_timeout(BOUND)
        .expect("the worker is in the write");
    // The applier queues Open(wider) of revision 1 and an item of its own. A line follows it.
    // Then revision 2 coalesces into Closed through want(), which keeps the wider limits.
    assert!(sink.commands.want(Command {
        revision: 1,
        wish: Wish::Open(wider),
    }));
    sink.sender
        .send(FileItem::Command(Arc::clone(&sink.commands)))
        .unwrap();
    sink.line("queued line past the narrow cap, under the wider one");
    assert!(!sink.commands.want(Command {
        revision: 2,
        wish: Wish::Closed { kept: None },
    }));
    assert_eq!(
        sink.commands.latest().map(|command| command.wish),
        Some(Wish::Closed { kept: Some(wider) }),
        "the cell holds Closed with the limits of the Open it coalesced with"
    );
    release.send(()).unwrap();
    assert!(sink.barrier());
    let written = sink.read(19_000);
    assert!(
        written.contains("queued line"),
        "the queued line got the wider cap: {written}"
    );
    assert_eq!(sink.count(|counts| &counts.full), 0, "no file_full");
    sink.settled(&idled, 4);
    let closes = sink.hooks.closes.lock().unwrap().clone();
    assert!(closes.contains(&true), "a close ran: {closes:?}");
}
