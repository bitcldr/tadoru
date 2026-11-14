//! The queue of `log-file` in the pipe (task 11b): its budget, its reasons, the copies of a barrier
//! and the commands of each revision. A queue that the test reads stands for the worker, and one
//! test runs the real worker over a directory of the test.

use std::num::NonZeroU32;

use super::*;

/// A queue of `log-file` that the test reads, as the distributor sees a worker.
fn held_link(lines: usize) -> (FileLink, Receiver<FileItem>) {
    let (sender, receiver) = mpsc::sync_channel(lines + CONTROL + 1);
    (
        FileLink {
            sender,
            commands: Arc::default(),
        },
        receiver,
    )
}

fn wide() -> file::Limits {
    file::Limits {
        bytes: 1 << 40,
        days: NonZeroU32::MAX,
    }
}

fn on(pipe: &Pipe, revision: u64, link: &FileLink, limits: file::Limits) {
    pipe.want_file(Wanted {
        revision,
        file: Want::On {
            link: link.clone(),
            limits,
        },
    });
}

fn off(pipe: &Pipe, revision: u64) {
    pipe.want_file(Wanted {
        revision,
        file: Want::Off,
    });
}

/// The next item of the queue of the file, within the deadline.
fn next(receiver: &Receiver<FileItem>) -> FileItem {
    receiver
        .recv_timeout(DEADLINE)
        .expect("the distributor hands an item to the file")
}

/// The text of a line of the queue, settled as written.
fn written(item: FileItem) -> String {
    match item {
        FileItem::Line(Lined::Shared(mut share)) => {
            share.received();
            let text = String::from_utf8(share.line().to_vec()).unwrap();
            share.settle(None);
            text
        }
        _ => panic!("not a line"),
    }
}

fn is_command(item: &FileItem) -> bool {
    matches!(item, FileItem::Command(_))
}

fn says(item: FileItem, message: &str) -> bool {
    written(item).contains(message)
}

/// Log each of `messages` as an event, through the real forms, on a thread of its own.
fn say(dispatch: &Dispatch, sink: &Sink, messages: &[&'static str]) {
    log_all(dispatch, sink, messages);
}

/// Each event goes to standard output and to the queue of the file, after the command of the
/// revision, and each claim of the file gives its bytes back once it settles. Break: an event not
/// handed to the file.
#[test]
fn an_event_goes_to_standard_output_and_to_the_file() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(64);
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["a"]);
    say(&dispatch, &sink, &["b"]);
    handed(&pipe, &sink);
    assert!(is_command(&next(&receiver)));
    assert!(pipe.shared().file.reserved() > 0);
    assert!(says(next(&receiver), "a"));
    assert!(says(next(&receiver), "b"));
    assert_eq!(pipe.shared().file.reserved(), 0);
    assert_eq!(pipe.shared().file.queued.load(Ordering::SeqCst), 0);
    assert_eq!(
        link.commands.take(),
        Some(Command {
            revision: 1,
            wish: Wish::Open(wide())
        })
    );
}

/// A queue of the file with no line or no byte free loses the line for the file alone, as
/// `file_queue_full`, with no warning of standard output, and standard output still gets it.
/// Break: a loss of the file counted for the warning of standard output.
#[test]
fn a_full_queue_of_the_file_loses_for_the_file_alone() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = Pipe::with_file_bounds(
        Bounds {
            lines: 64,
            bytes: 1 << 20,
        },
        Bounds {
            lines: 64,
            bytes: 1 << 20,
        },
        Bounds {
            lines: 1,
            bytes: 1 << 20,
        },
        sink.clone(),
    )
    .unwrap();
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(1);
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["one", "two", "three"]);
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::FileQueueFull), 2);
    assert_eq!(waiting(&pipe, Loss::FileQueueFull), 0);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 0);
    let lines = sink.clone();
    bounded(&sink, "standard output", move || {
        while lines.lines().len() < 3 {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    assert!(is_command(&next(&receiver)));
    assert!(says(next(&receiver), "one"));

    // And by its bytes: a line larger than what the file queue holds.
    let sink = Sink::new(true, Mode::Fine);
    let pipe = Pipe::with_file_bounds(
        Bounds {
            lines: 64,
            bytes: 1 << 20,
        },
        Bounds {
            lines: 64,
            bytes: 1 << 20,
        },
        Bounds {
            lines: 64,
            bytes: 16,
        },
        sink.clone(),
    )
    .unwrap();
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, _receiver) = held_link(64);
    on(&pipe, 1, &link, wide());
    say(
        &dispatch,
        &sink,
        &["a line longer than the sixteen bytes of the queue"],
    );
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::FileQueueFull), 1);
    assert_eq!(pipe.shared().file.reserved(), 0);
}

/// The setup token goes to standard output alone, never to the file (ADR-326 point 8). Break: a
/// plain item handed to the file.
#[test]
fn the_setup_token_never_reaches_the_file() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(64);
    on(&pipe, 1, &link, wide());
    pipe.print("setup token: abc\n");
    say(&dispatch, &sink, &["a line"]);
    handed(&pipe, &sink);
    assert!(is_command(&next(&receiver)));
    assert!(says(next(&receiver), "a line"));
    assert!(
        receiver.try_recv().is_err(),
        "nothing else: the token is not in the ring"
    );
}

/// A drain passes a copy of its barrier to the file after the lines before it, and waits for its
/// answer as well as that of standard output, within its deadline. Break: a barrier that reaches
/// standard output alone.
#[test]
fn a_drain_waits_for_the_file_too() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(64);
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["before"]);
    let answered = draining(&pipe);
    assert!(is_command(&next(&receiver)));
    assert!(says(next(&receiver), "before"));
    let FileItem::Barrier(answer) = next(&receiver) else {
        panic!("the barrier comes after the line");
    };
    assert!(
        answered.recv_timeout(Duration::from_millis(200)).is_err(),
        "the drain waits for the file"
    );
    answer.send(true);
    assert_eq!(answered.recv_timeout(DEADLINE).unwrap(), Drained::Written);

    // A copy that the file holds past the deadline ends the drain at its deadline.
    let answered = draining_for(&pipe, Duration::from_millis(100));
    let FileItem::Barrier(_held) = next(&receiver) else {
        panic!("a barrier");
    };
    assert_eq!(answered.recv_timeout(DEADLINE).unwrap(), Drained::TimedOut);
}

/// Commands follow the newest revision, in the order of the lines: an Off after an On, and an On
/// again with new limits, fold into one command item, which reads the latest; an older revision
/// changes nothing; and an Off stops the lines for the file but still sends it the barriers. Break:
/// a revision applied with no look at the one applied before.
#[test]
fn commands_follow_the_newest_revision() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(64);
    let newer = file::Limits {
        bytes: 1 << 30,
        days: NonZeroU32::new(7).unwrap(),
    };
    // Each step waits until the distributor took it, so each line meets the state before it.
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["a"]);
    handed(&pipe, &sink);
    off(&pipe, 2);
    on(&pipe, 3, &link, newer);
    say(&dispatch, &sink, &["b"]);
    handed(&pipe, &sink);
    // Older than what runs, so it changes nothing.
    off(&pipe, 2);
    say(&dispatch, &sink, &["c"]);
    handed(&pipe, &sink);
    assert!(is_command(&next(&receiver)));
    assert!(says(next(&receiver), "a"));
    assert!(says(next(&receiver), "b"));
    assert!(says(next(&receiver), "c"));
    assert_eq!(
        link.commands.take().map(|command| command.wish),
        Some(Wish::Open(newer)),
        "the latest wish of a burst that ends in Open is Open"
    );

    off(&pipe, 4);
    say(&dispatch, &sink, &["d"]);
    let answered = draining(&pipe);
    assert!(is_command(&next(&receiver)));
    // The Closed carries the limits of the Open it coalesced with (LF11-002).
    let Some(Wish::Closed { kept: Some(_) }) = link.commands.take().map(|command| command.wish)
    else {
        panic!("Closed with kept limits");
    };
    let FileItem::Barrier(answer) = next(&receiver) else {
        panic!("an Off sends no line, and still the barrier");
    };
    answer.send(true);
    assert_eq!(answered.recv_timeout(DEADLINE).unwrap(), Drained::Written);
}

/// A burst of revisions needs one slot of the pipe and one of the queue of the file: the last one
/// takes effect with no later revision, an Off at the end too, and no item waits beyond its slot
/// (review LF11-P-003). Break: an item of the queue of the file for each revision.
#[test]
fn a_burst_of_revisions_takes_one_slot() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(1);
    for revision in 1..=201 {
        match revision % 2 {
            1 => on(&pipe, revision, &link, wide()),
            _ => off(&pipe, revision),
        }
    }
    say(&dispatch, &sink, &["on at the end"]);
    handed(&pipe, &sink);
    off(&pipe, 202);
    say(&dispatch, &sink, &["off at the end"]);
    handed(&pipe, &sink);
    assert!(!pipe.shared().wake_queued.load(Ordering::SeqCst));
    assert!(is_command(&next(&receiver)));
    assert!(says(next(&receiver), "on at the end"));
    assert!(
        receiver.try_recv().is_err(),
        "one command item, and no other line"
    );
    assert_eq!(
        link.commands.take(),
        Some(Command {
            revision: 202,
            wish: Wish::Closed { kept: Some(wide()) },
        })
    );
}

/// The real worker writes the live lines of the pipe to the file of the day, and answers the
/// barrier. Break: a worker that drops the lines of the queue.
#[test]
fn the_worker_writes_the_lines_of_the_pipe() {
    let root = tempfile::tempdir().unwrap();
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, _worker) = start_file(root.path().to_path_buf(), wide()).unwrap();
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["one"]);
    say(&dispatch, &sink, &["two"]);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let today = file::Day::of(SystemTime::now());
    let text = [today, file::Day::before(today)]
        .into_iter()
        .filter_map(|day| std::fs::read_to_string(root.path().join("logs").join(day.name()?)).ok())
        .collect::<String>();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines[0].contains("one") && lines[1].contains("two"),
        "{text}"
    );
    assert_eq!(pipe.shared().file.reserved(), 0);
    assert_eq!(lost_in_all(&pipe), 0);
}
