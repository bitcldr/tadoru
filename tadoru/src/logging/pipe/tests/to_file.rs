//! The queue of `log-file` in the pipe (task 11b): its budget, its reasons, the copies of a barrier
//! and the commands of each revision. A queue that the test reads stands for the worker, and one
//! test runs the real worker over a directory of the test.

use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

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

/// Log each of `messages` as an event, through the real forms, on a thread of its own.
fn say(dispatch: &Dispatch, sink: &Sink, messages: &[&'static str]) {
    log_all(dispatch, sink, messages);
}

/// Whether the line of `item` is the event of `message`, settled as written.
fn says(item: FileItem, message: &str) -> bool {
    written(item).contains(message)
}

/// The next item of the queue, within the deadline.
fn next_any(receiver: &Receiver<FileItem>) -> FileItem {
    receiver
        .recv_timeout(DEADLINE)
        .expect("the distributor hands an item to the file")
}

/// The next item of the queue that is no empty replay. Each On replays the ring, which holds no
/// line of the file in these tests.
fn next(receiver: &Receiver<FileItem>) -> FileItem {
    loop {
        match next_any(receiver) {
            FileItem::Replay(replayed) => assert!(replayed.lines.is_empty(), "an empty replay"),
            item => return item,
        }
    }
}

/// Whether the queue holds nothing more but empty replays.
fn nothing_more(receiver: &Receiver<FileItem>) -> bool {
    while let Ok(item) = receiver.try_recv() {
        match item {
            FileItem::Replay(replayed) if replayed.lines.is_empty() => {}
            _ => return false,
        }
    }
    true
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
    assert!(nothing_more(&receiver), "nothing else");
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
        link.commands.take(),
        Some(Command {
            revision: 3,
            wish: Wish::Open(newer)
        })
    );

    off(&pipe, 4);
    say(&dispatch, &sink, &["d"]);
    let answered = draining(&pipe);
    assert!(is_command(&next(&receiver)));
    assert_eq!(
        link.commands.take().map(|command| command.wish),
        Some(Wish::Closed { kept: Some(newer) }),
        "the Closed carries the limits of the Open it coalesced with (LF11-002)"
    );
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
        nothing_more(&receiver),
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

/// The real worker writes the replay of the ring, then the live lines of the pipe, to the file of
/// the day, and answers the barrier. Break: a worker that skips the lines of a replay.
#[test]
fn the_worker_writes_the_lines_of_the_pipe() {
    let root = tempfile::tempdir().unwrap();
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    say(&dispatch, &sink, &["from the ring"]);
    handed(&pipe, &sink);
    let (link, _worker) =
        start_file(root.path().to_path_buf(), wide(), Default::default()).unwrap();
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
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[0].contains("from the ring"), "{text}");
    assert!(
        lines[1].contains("one") && lines[2].contains("two"),
        "{text}"
    );
    assert_eq!(pipe.shared().file.reserved(), 0);
    assert_eq!(lost_in_all(&pipe), 0);
}

/// The text of the file named for `days` ahead of the day in UTC, under `root`, across midnight
/// too, and whether a file of a day in UTC itself exists.
fn text_of_the_zone_day(root: &Path, before: SystemTime, after: SystemTime) -> (String, bool) {
    let ahead = |at| file::Day::in_zone(at, Some(86_400));
    let text = [ahead(before), ahead(after)]
        .into_iter()
        .filter_map(|day| std::fs::read_to_string(root.join("logs").join(day.name()?)).ok())
        .collect();
    let utc = file::Day::of(before);
    let in_utc = utc == file::Day::of(after)
        && root
            .join("logs")
            .join(utc.name().unwrap_or_default())
            .exists();
    (text, in_utc)
}

/// The worker names its file by the day of the zone that it is given: a zone a day east of UTC
/// writes the file of the next day in UTC (review LT-A-004). Break: `Today::system()` at the start
/// of the worker in place of `Today::in_zone(zone)`.
#[test]
fn the_worker_names_its_file_by_the_day_of_the_zone() {
    let root = tempfile::tempdir().unwrap();
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let zone = crate::logging::Zone::default();
    zone.set(Some(86_400));
    let (link, _worker) = start_file(root.path().to_path_buf(), wide(), zone).unwrap();
    on(&pipe, 1, &link, wide());
    let before = SystemTime::now();
    say(&dispatch, &sink, &["in the zone"]);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let (text, in_utc) = text_of_the_zone_day(root.path(), before, SystemTime::now());
    assert!(text.contains("in the zone"), "{text}");
    assert!(!in_utc, "no file of the day in UTC");
}

/// The switch of the applier gives its zone to the worker that it starts, so the file follows the
/// zone of the log (review LT-A-004). Break: `FileSwitch::start` with a zone of its own.
#[test]
fn the_switch_gives_its_zone_to_the_worker() {
    let root = tempfile::tempdir().unwrap();
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    log.zone().set(Some(86_400));
    let switch = crate::logging::FileSwitch::new(pipe.clone(), root.path().to_path_buf())
        .in_zone(log.zone());
    switch.apply(&node_of("log_file_days = 1\nlog_file_mib = 16\n"));
    let before = SystemTime::now();
    say(&dispatch, &sink, &["through the switch"]);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let (text, in_utc) = text_of_the_zone_day(root.path(), before, SystemTime::now());
    assert!(text.contains("through the switch"), "{text}");
    assert!(!in_utc, "no file of the day in UTC");
}

/// Log `message` through `dispatch` with the target `target`, on a thread of its own.
#[cfg(debug_assertions)]
fn say_as(dispatch: &Dispatch, sink: &Sink, target: &'static str, message: &'static str) {
    let dispatch = dispatch.clone();
    bounded(sink, "a producer", move || {
        tracing::dispatcher::with_default(&dispatch, || match target {
            "hyper::proto" => tracing::error!(target: "hyper::proto", "{message}"),
            _ => tracing::error!(target: "tadoru::test", "{message}"),
        });
    });
}

/// The texts of the lines of a replay, settled as written, and its counts.
fn replay_of(item: FileItem) -> (Vec<String>, u64, u64, bool) {
    let FileItem::Replay(replayed) = item else {
        panic!("not a replay");
    };
    let file::Replayed {
        lines,
        unavailable,
        excluded,
        since_off,
        ..
    } = replayed;
    let texts = lines
        .into_iter()
        .map(|mut line| {
            line.received();
            let text = String::from_utf8(line.line().to_vec()).unwrap();
            line.settle(None);
            text
        })
        .collect();
    (texts, unavailable, excluded, since_off)
}

/// Whether each text holds its message, in order.
fn hold_in_order(texts: &[String], messages: &[&str]) -> bool {
    texts.len() == messages.len()
        && texts
            .iter()
            .zip(messages)
            .all(|(text, message)| text.contains(message))
}

/// The file starts with the lines that the ring held since the start, oldest first, and then the
/// live lines (review LG-A-015). Break: a switch that hands the live lines alone.
#[test]
fn the_file_starts_with_the_lines_of_the_ring() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(64);
    say(&dispatch, &sink, &["start one", "start two", "start three"]);
    handed(&pipe, &sink);
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["live"]);
    handed(&pipe, &sink);
    assert!(is_command(&next_any(&receiver)));
    let (texts, unavailable, excluded, since_off) = replay_of(next_any(&receiver));
    assert!(
        hold_in_order(&texts, &["start one", "start two", "start three"]),
        "{texts:?}"
    );
    assert_eq!((unavailable, excluded, since_off), (0, 0, false));
    assert!(says(next_any(&receiver), "live"));
    assert_eq!(pipe.shared().file.reserved(), 0);
}

/// While a read holds the ring, the switch waits for the replay, and each live line goes to the
/// file after it: a server line, a library line that the ring never takes, and the lines past the
/// backlog of the ring, which the ring loses as `ring_busy` and the file still gets. A drain in that
/// time gets no answer before the replay is out (reviews LF11-P-004, LF11-P-005). Break: live lines
/// of the pending switch handed through the ring alone.
#[cfg(debug_assertions)]
#[test]
fn a_held_ring_keeps_the_live_lines_for_after_the_replay() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(512, 1 << 22, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(4096);
    say(&dispatch, &sink, &["before"]);
    handed(&pipe, &sink);
    let reader = pipe.logs();
    let hold = reader.hold();
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["held server line"]);
    say_as(&dispatch, &sink, "hyper::proto", "held library line");
    let many: Vec<&'static str> = vec!["past the backlog"; 300];
    say(&dispatch, &sink, &many);
    handed(&pipe, &sink);
    let answered = draining(&pipe);
    assert!(is_command(&next_any(&receiver)));
    assert!(
        receiver.recv_timeout(Duration::from_millis(200)).is_err(),
        "nothing goes to the file while the replay waits"
    );
    assert!(
        answered.try_recv().is_err(),
        "the drain waits for the replay"
    );
    drop(hold);
    let (texts, _, _, _) = replay_of(next_any(&receiver));
    assert!(hold_in_order(&texts, &["before"]), "{texts:?}");
    assert!(says(next_any(&receiver), "held server line"));
    assert!(says(next_any(&receiver), "held library line"));
    for _ in 0..300 {
        assert!(says(next_any(&receiver), "past the backlog"));
    }
    let FileItem::Barrier(answer) = next_any(&receiver) else {
        panic!("the barrier after the held lines");
    };
    answer.send(true);
    assert_eq!(answered.recv_timeout(DEADLINE).unwrap(), Drained::Written);
    assert!(lost(&pipe, Loss::RingBusy) > 0, "the ring lost some");
    assert_eq!(lost(&pipe, Loss::FileQueueFull), 0);
}

/// A replay larger than the room of the queue keeps the newest lines, and counts each line left
/// out once as `file_queue_full` (review LF11-P-006). Break: a replay that takes no account of the
/// room of the queue.
#[test]
fn a_replay_keeps_the_newest_within_the_room_of_the_queue() {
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
            lines: 3,
            bytes: 1 << 20,
        },
        sink.clone(),
    )
    .unwrap();
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(3);
    say(&dispatch, &sink, &["one", "two", "three", "four", "five"]);
    handed(&pipe, &sink);
    on(&pipe, 1, &link, wide());
    handed(&pipe, &sink);
    assert!(is_command(&next_any(&receiver)));
    let (texts, unavailable, excluded, _) = replay_of(next_any(&receiver));
    assert!(
        hold_in_order(&texts, &["three", "four", "five"]),
        "{texts:?}"
    );
    assert_eq!((unavailable, excluded), (0, 2));
    assert_eq!(lost(&pipe, Loss::FileQueueFull), 2);
    assert_eq!(pipe.shared().file.reserved(), 0);
}

/// An Off and an On again replay only the lines that the file missed while it was off, and none
/// that it got live (review LF11-P-001, decision 546). Break: an On after an Off that replays from
/// the start.
#[test]
fn an_on_again_replays_only_what_the_file_missed() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(64);
    say(&dispatch, &sink, &["at the start"]);
    handed(&pipe, &sink);
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["live one", "live two"]);
    handed(&pipe, &sink);
    off(&pipe, 2);
    say(&dispatch, &sink, &["while off one", "while off two"]);
    handed(&pipe, &sink);
    on(&pipe, 3, &link, wide());
    say(&dispatch, &sink, &["live again"]);
    handed(&pipe, &sink);
    assert!(is_command(&next_any(&receiver)));
    let (start, ..) = replay_of(next_any(&receiver));
    assert!(hold_in_order(&start, &["at the start"]), "{start:?}");
    assert!(says(next_any(&receiver), "live one"));
    assert!(says(next_any(&receiver), "live two"));
    let (again, unavailable, excluded, since_off) = replay_of(next_any(&receiver));
    assert!(
        hold_in_order(&again, &["while off one", "while off two"]),
        "{again:?}"
    );
    assert_eq!((unavailable, excluded, since_off), (0, 0, true));
    assert!(says(next_any(&receiver), "live again"));
    assert!(nothing_more(&receiver));
    assert_eq!(lost_in_all(&pipe), 0);
}

/// Lines from eight threads before the switch, while it waits for the replay, and after it: each
/// is in the file once, all of the first in the replay, and the second before the third. The hold
/// of the ring is the gate that keeps the switch pending (review LG-C-006). Break: a boundary drawn
/// at the end of the replay, so the lines of the wait are in the replay and live.
#[cfg(debug_assertions)]
#[test]
fn lines_from_many_threads_meet_the_boundary_once() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(4096, 1 << 22, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(4096);
    let wave = |name: &'static str| {
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                let dispatch = dispatch.clone();
                std::thread::spawn(move || {
                    tracing::dispatcher::with_default(&dispatch, || {
                        for line in 0..20 {
                            tracing::error!(target: "tadoru::test", "{name} {thread} {line}");
                        }
                    });
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    };
    wave("first");
    handed(&pipe, &sink);
    let reader = pipe.logs();
    let hold = reader.hold();
    on(&pipe, 1, &link, wide());
    wave("second");
    handed(&pipe, &sink);
    drop(hold);
    wave("third");
    handed(&pipe, &sink);
    assert!(is_command(&next_any(&receiver)));
    let (replayed, ..) = replay_of(next_any(&receiver));
    let mut live = Vec::new();
    while let Ok(item) = receiver.recv_timeout(Duration::from_millis(500)) {
        live.push(written(item));
    }
    let count = |texts: &[String], name: &str| texts.iter().filter(|t| t.contains(name)).count();
    assert_eq!(count(&replayed, "first "), 160);
    assert_eq!(count(&replayed, "second "), 0);
    assert_eq!(count(&live, "first "), 0);
    assert_eq!(count(&live, "second "), 160);
    assert_eq!(count(&live, "third "), 160);
    let last_second = live.iter().rposition(|t| t.contains("second ")).unwrap();
    let first_third = live.iter().position(|t| t.contains("third ")).unwrap();
    assert!(
        last_second < first_third,
        "the second wave before the third"
    );
    let mut seen = std::collections::HashSet::new();
    for text in replayed.iter().chain(&live) {
        let message = text.rsplit(": ").next().unwrap().to_owned();
        assert!(seen.insert(message), "{text} twice");
    }
}

/// A node of `text`, read as the server reads `node.toml`.
fn node_of(text: &str) -> config::Node {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    std::fs::write(&path, text).unwrap();
    config::Node::read(&path).unwrap()
}

/// The text of the file of the day under `root`, across midnight too.
fn file_text(root: &Path) -> String {
    let today = file::Day::of(SystemTime::now());
    [file::Day::before(today), today]
        .into_iter()
        .filter_map(|day| std::fs::read_to_string(root.join("logs").join(day.name()?)).ok())
        .collect()
}

/// The limits that the switch sent the worker last.
fn sent(switch: &crate::logging::FileSwitch) -> Option<Wish> {
    let worker = switch.worker.lock().unwrap();
    let (link, _) = worker.as_ref()?;
    link.commands.latest().map(|command| command.wish)
}

/// A revision with days turns the file on, one with none turns it off, and one with days again
/// turns it on with the lines that it missed, all through one worker. The room of each revision is
/// its MiB in bytes (review LF11-P-010). Break: a revision of 0 days that sends nothing.
#[test]
fn a_revision_turns_the_file_on_and_off() {
    let root = tempfile::tempdir().unwrap();
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let switch = crate::logging::FileSwitch::new(pipe.clone(), root.path().to_path_buf());
    switch.apply(&node_of("log_file_days = 1\nlog_file_mib = 16\n"));
    say(&dispatch, &sink, &["while on"]);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert!(file_text(root.path()).contains("while on"));
    assert_eq!(
        sent(&switch),
        Some(Wish::Open(file::Limits {
            bytes: 16_777_216,
            days: NonZeroU32::new(1).unwrap(),
        }))
    );
    switch.apply(&node_of("log_file_days = 0\n"));
    say(&dispatch, &sink, &["while off"]);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    // The Closed carries the limits of the Open it coalesced with (LF11-002).
    let Some(Wish::Closed { kept }) = sent(&switch) else {
        panic!("Closed with kept limits");
    };
    assert!(matches!(kept, Some(file::Limits { .. })));
    assert!(!file_text(root.path()).contains("while off"));
    for (mib, bytes) in [
        (256_u64, 268_435_456_u64),
        (4_096, 4_294_967_296),
        (65_536, 68_719_476_736),
    ] {
        switch.apply(&node_of(&format!(
            "log_file_days = 2\nlog_file_mib = {mib}\n"
        )));
        assert_eq!(pipe.drain(DEADLINE), Drained::Written);
        assert_eq!(
            sent(&switch),
            Some(Wish::Open(file::Limits {
                bytes,
                days: NonZeroU32::new(2).unwrap(),
            })),
            "{mib}"
        );
    }
    let text = file_text(root.path());
    assert_eq!(text.matches("while on").count(), 1, "{text}");
    assert_eq!(text.matches("while off").count(), 1, "{text}");
    assert_eq!(lost_in_all(&pipe), 0);
}

/// A start of the worker that fails leaves the file off, and the next revision starts it, once
/// (design, "A failure to start it writes a warning and leaves the file off"). Break: a switch
/// that keeps the failure.
#[test]
fn a_failed_start_tries_again_at_the_next_revision() {
    let root = tempfile::tempdir().unwrap();
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let switch = crate::logging::FileSwitch::new(pipe.clone(), root.path().to_path_buf());
    switch.fail_start.store(true, Ordering::SeqCst);
    let node = node_of("log_file_days = 1\n");
    switch.apply(&node);
    say(&dispatch, &sink, &["no file yet"]);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert!(switch.worker.lock().unwrap().is_none());
    assert_eq!(file_text(root.path()), "");
    switch.apply(&node);
    say(&dispatch, &sink, &["a file now"]);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let text = file_text(root.path());
    assert!(text.contains("a file now"), "{text}");
    assert!(text.contains("no file yet"), "the replay: {text}");
}

/// A file that refuses its lines while standard output is held: the worker settles each line as
/// `file_write_failed` without a wait on standard output (review LG-P-003). Break: a worker that
/// writes its warning to standard output itself.
#[test]
fn a_failing_file_does_not_wait_on_standard_output() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("logs")).unwrap();
    std::fs::set_permissions(
        root.path().join("logs"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let today = file::Day::of(SystemTime::now());
    for day in [file::Day::before(today), today] {
        std::os::unix::fs::symlink(
            elsewhere.path().join("target"),
            root.path().join("logs").join(day.name().unwrap()),
        )
        .unwrap();
    }
    let sink = Sink::shut();
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let switch = crate::logging::FileSwitch::new(pipe.clone(), root.path().to_path_buf());
    switch.apply(&node_of("log_file_days = 1\n"));
    say(&dispatch, &sink, &["refused one", "refused two"]);
    until(&pipe, &sink, "the worker", |shared| {
        shared.total[Loss::FileWriteFailed.index()].load(Ordering::Relaxed) >= 2
    });
    assert_eq!(pipe.shared().file.reserved(), 0);
    assert!(!elsewhere.path().join("target").exists());
    sink.set(true);
}

/// An Off while a replay is pending keeps the unfinished range, so a later On replays it with the
/// lines of the time off, and the live lines of the pending time are not written twice (decision
/// 550, review LF11-001). The ring is held through On and Off; a live line B goes to Pending.held;
/// Off coalesces into Closed and sends B; later On replays A and the lines of the time off.
/// Break: the Off branch that advances the replay checkpoint past A.
#[cfg(debug_assertions)]
#[test]
fn an_off_while_pending_keeps_the_unfinished_replay() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(512, 1 << 22, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(4096);
    say(&dispatch, &sink, &["ring A"]);
    handed(&pipe, &sink);
    let reader = pipe.logs();
    let hold = reader.hold();
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["pending B"]);
    handed(&pipe, &sink);
    off(&pipe, 2);
    // One Command item for all three wants, which coalesce in the Commands cell. The On of
    // revision 1 sent it.
    assert!(is_command(&next_any(&receiver)));
    // The B line, which went live through Target::Hold while Pending. The Off sends it, so it
    // arriving says the distributor applied the Off with the ring still held. A wake holds no
    // claim of the pipe, so `handed` does not wait for it, and a hold dropped first lets the Off
    // send the replay of A before B.
    assert!(says(next_any(&receiver), "pending B"));
    drop(hold);
    say(&dispatch, &sink, &["off line"]);
    handed(&pipe, &sink);
    on(&pipe, 3, &link, wide());
    say(&dispatch, &sink, &["after"]);
    handed(&pipe, &sink);
    // The replay of the second On: A and off-line, but NOT B, which already reached the worker
    // (decision 550, review LF11-001).
    let (texts, unavailable, excluded, _since_off) = replay_of(next_any(&receiver));
    let joined = texts.join("\n");
    assert!(joined.contains("ring A"), "A is replayed: {texts:?}");
    assert!(joined.contains("off line"), "off-line in replay: {texts:?}");
    assert!(!joined.contains("pending B"), "B not twice: {texts:?}");
    assert_eq!((unavailable, excluded), (0, 0));
    // Then the live line after.
    assert!(says(next_any(&receiver), "after"));
}

/// A barrier that reaches the file while the replay is pending waits for the replay before it
/// answers. The test proves the barrier reached Pending with a counter of the held items (review
/// LF11-005). Break: a barrier that goes to the worker before the replay is out.
#[cfg(debug_assertions)]
#[test]
fn a_barrier_in_pending_waits_for_the_replay() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(512, 1 << 22, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(4096);
    say(&dispatch, &sink, &["before"]);
    handed(&pipe, &sink);
    let reader = pipe.logs();
    let hold = reader.hold();
    on(&pipe, 1, &link, wide());
    handed(&pipe, &sink);
    let before = pipe.shared().pending_held.load(Ordering::Relaxed);
    let answered = draining(&pipe);
    until(&pipe, &sink, "the barrier reached Pending", move |shared| {
        shared.pending_held.load(Ordering::Relaxed) > before
    });
    assert!(
        answered.recv_timeout(Duration::from_millis(200)).is_err(),
        "the drain waits for the replay"
    );
    drop(hold);
    // The Command item of the On(1).
    assert!(is_command(&next_any(&receiver)));
    let FileItem::Replay(replayed) = next_any(&receiver) else {
        panic!("a replay goes before the barrier");
    };
    assert!(!replayed.lines.is_empty());
    let FileItem::Barrier(answer) = next_any(&receiver) else {
        panic!("the barrier after the replay");
    };
    answer.send(true);
    assert_eq!(answered.recv_timeout(DEADLINE).unwrap(), Drained::Written);
}

/// A line sent while the file is off still reaches the file at a later On: the skip set holds the
/// exact seq of each line that the file already got, and a barrier adds none to it (review
/// LF11-C-001). The ring is held through On, line B, a drain barrier and Off. C goes out while the
/// file is off. Once the ring frees, a later On replays A and C, and B is not written twice.
/// Break: a skip range counted from the number of held items.
#[cfg(debug_assertions)]
#[test]
fn a_barrier_in_the_held_lines_does_not_skip_a_line() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(512, 1 << 22, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(4096);
    say(&dispatch, &sink, &["line A"]);
    handed(&pipe, &sink);
    let reader = pipe.logs();
    let hold = reader.hold();
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["line B"]);
    handed(&pipe, &sink);
    // One barrier among the held items, which takes no seq of its own.
    let answered = draining(&pipe);
    until(&pipe, &sink, "the barrier reached Pending", |shared| {
        shared.pending_held.load(Ordering::Relaxed) >= 2
    });
    off(&pipe, 2);
    handed(&pipe, &sink);
    say(&dispatch, &sink, &["line C"]);
    handed(&pipe, &sink);
    drop(hold);
    on(&pipe, 3, &link, wide());
    say(&dispatch, &sink, &["line D"]);
    handed(&pipe, &sink);
    // Each line of the file, in order, with the replays flattened.
    let mut got: Vec<String> = Vec::new();
    while let Ok(item) = receiver.recv_timeout(Duration::from_millis(500)) {
        match item {
            FileItem::Replay(replayed) => got.extend(replay_of(FileItem::Replay(replayed)).0),
            FileItem::Line(_) => got.push(written(item)),
            FileItem::Barrier(answer) => answer.send(true),
            FileItem::Command(_) => {}
        }
    }
    let _ = answered.recv_timeout(DEADLINE);
    for name in ["line A", "line B", "line C", "line D"] {
        let seen = got.iter().filter(|text| text.contains(name)).count();
        assert_eq!(seen, 1, "{name} once in {got:?}");
    }
}

/// Two interrupted replays in a row keep every seq that the file already got: after On, B, Off, C,
/// On, D, Off and a last On, each of the lines is in the file exactly once (review LF11-C-002).
/// Break: a skip that keeps the newest range alone, which replays B again.
#[cfg(debug_assertions)]
#[test]
fn repeated_interrupted_replays_write_each_line_once() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(512, 1 << 22, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let (link, receiver) = held_link(4096);
    say(&dispatch, &sink, &["line A"]);
    handed(&pipe, &sink);
    let reader = pipe.logs();
    let hold = reader.hold();
    on(&pipe, 1, &link, wide());
    say(&dispatch, &sink, &["line B"]);
    handed(&pipe, &sink);
    off(&pipe, 2);
    handed(&pipe, &sink);
    say(&dispatch, &sink, &["line C"]);
    handed(&pipe, &sink);
    on(&pipe, 3, &link, wide());
    say(&dispatch, &sink, &["line D"]);
    handed(&pipe, &sink);
    off(&pipe, 4);
    handed(&pipe, &sink);
    say(&dispatch, &sink, &["line E"]);
    handed(&pipe, &sink);
    drop(hold);
    on(&pipe, 5, &link, wide());
    say(&dispatch, &sink, &["line F"]);
    handed(&pipe, &sink);
    let mut got: Vec<String> = Vec::new();
    while let Ok(item) = receiver.recv_timeout(Duration::from_millis(500)) {
        match item {
            FileItem::Replay(replayed) => got.extend(replay_of(FileItem::Replay(replayed)).0),
            FileItem::Line(_) => got.push(written(item)),
            FileItem::Barrier(answer) => answer.send(true),
            FileItem::Command(_) => {}
        }
    }
    for name in ["line A", "line B", "line C", "line D", "line E", "line F"] {
        let seen = got.iter().filter(|text| text.contains(name)).count();
        assert_eq!(seen, 1, "{name} once in {got:?}");
    }
}
