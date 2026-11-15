//! The thread `log` writes the ring of recent lines (`11-console-parity/04-logs-and-stats.md`,
//! task 7c). The ring is held through its hook, so each test sees when a line waits, with no
//! sleep. Each test names the break that it catches.

use api::logs::{Anchor, Limit, Query, Reader, Snapshot};

use super::*;

/// The newest lines of the ring, newest first.
fn newest(reader: &Reader) -> Snapshot {
    reader.read(&Query {
        level: api::logs::Level::Trace,
        since_ms: None,
        until_ms: None,
        anchor: Anchor::Newest,
        limit: Limit::new(Limit::MAX).unwrap(),
    })
}

/// The seqs that the ring holds, oldest first.
fn held(reader: &Reader) -> Vec<u64> {
    let mut seqs: Vec<_> = newest(reader)
        .lines()
        .iter()
        .map(|entry| entry.seq().value())
        .collect();
    seqs.reverse();
    seqs
}

/// Wait, within the deadline, until `probe` holds.
fn waits(sink: &Sink, what: &str, probe: impl Fn() -> bool + Send + 'static) {
    bounded(sink, what, move || {
        while !probe() {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
}

/// Log `count` events of `text`, at `error`, on a thread of their own.
fn events(dispatch: &Dispatch, sink: &Sink, count: usize, text: String) {
    let dispatch = dispatch.clone();
    bounded(sink, "a producer", move || {
        tracing::dispatcher::with_default(&dispatch, || {
            for _ in 0..count {
                tracing::error!(target: "tadoru::test", "{text}");
            }
        });
    });
}

/// A pipe and a queue of `log-out` of the bounds of the server.
fn server(sink: &Sink) -> Pipe {
    Pipe::with_bounds(
        Bounds {
            lines: LINES,
            bytes: BYTES,
        },
        Bounds {
            lines: OUT_LINES,
            bytes: OUT_BYTES,
        },
        sink.clone(),
    )
    .unwrap()
}

/// The wait of the thread `log` for its next item ends one interval after its last try of the
/// ring, whatever came between (review LR-P-002). Break: a wait of the whole interval from each
/// moment, and the wait after 60 ms is 100 ms.
#[test]
fn retry_waits_for_an_absolute_deadline() {
    let start = Instant::now();
    let interval = Duration::from_millis(100);
    let retry = Retry { last: start };
    assert_eq!(retry.wait(start, interval), Duration::from_millis(100));
    assert_eq!(
        retry.wait(start + Duration::from_millis(60), interval),
        Duration::from_millis(40)
    );
    assert_eq!(
        retry.wait(start + Duration::from_millis(150), interval),
        Duration::ZERO
    );
    let tried = Retry {
        last: start + Duration::from_millis(60),
    };
    assert_eq!(
        tried.wait(start + Duration::from_millis(100), interval),
        Duration::from_millis(60)
    );
}

/// Plain text and a barrier move the backlog of the ring too, so a line waits no longer where only
/// they come (review LR-P-002). The interval is one hour, so no wait ends: the line reaches the
/// ring by the items alone, by plain text and a barrier, and by a barrier alone (review
/// 7C-A-006). Break C2: no try of the ring before an item, and the ring is empty after the drain.
#[test]
fn plain_items_and_barriers_drain_the_backlog() {
    for plain in [true, false] {
        let sink = Sink::new(true, Mode::Fine);
        let pipe = queues(64, 1 << 20, &sink);
        pipe.shared().retry_ms.store(3_600_000, Ordering::Relaxed);
        let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
        let reader = pipe.logs();
        let hold = reader.hold();
        log_at(&dispatch, &sink, tracing::Level::INFO);
        let watching = reader.clone();
        waits(&sink, "the backlog", move || watching.backlog() == 1);
        drop(hold);
        if plain {
            pipe.print("plain\n");
        }
        assert_eq!(pipe.drain(DEADLINE), Drained::Written, "plain {plain}");
        assert_eq!(held(&reader), [1], "plain {plain}");
        assert_eq!(
            pipe.shared().retried.load(Ordering::Relaxed),
            0,
            "plain {plain}"
        );
    }
}

/// A line that a reader held back reaches the ring on a quiet log, at the end of a wait of the
/// thread `log` (review LG-A-007). Break C3: `recv` with a backlog, and the line waits for an item
/// that never comes, past the deadline.
#[test]
fn a_held_line_reaches_the_ring_on_a_quiet_log() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let reader = pipe.logs();
    let hold = reader.hold();
    log_at(&dispatch, &sink, tracing::Level::INFO);
    let watching = reader.clone();
    waits(&sink, "the backlog", move || watching.backlog() == 1);
    drop(hold);
    let watching = reader.clone();
    waits(&sink, "the line in the ring", move || {
        watching.backlog() == 0
    });
    assert_eq!(held(&reader), [1]);
    assert!(pipe.shared().retried.load(Ordering::Relaxed) >= 1);
}

/// A standard output that stops reading holds nothing from the ring: each of 200 events is in the
/// ring, the lines that standard output had no room for count as `stdout_full`, and the ring
/// counts no loss. Breaks C4: the ring skipped where standard output has no room, and it holds a
/// few lines; C5: each loss counted in the `lost` of the ring, and it counts the losses of
/// standard output.
#[test]
fn a_stalled_standard_output_holds_nothing_from_the_ring() {
    let sink = Sink::shut();
    let pipe = outlet(4, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    events(&dispatch, &sink, 200, "a line".to_string());
    handed(&pipe, &sink);
    let reader = pipe.logs();
    assert!(lost(&pipe, Loss::StdoutFull) > 0);
    assert_eq!(held(&reader), (1..=200).collect::<Vec<_>>());
    assert_eq!(reader.lost(), 0);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
}

/// A reader that holds the ring costs the ring alone: 256 events wait, the next 44 count as
/// `ring_busy` in the metric and in the `lost` of the ring, and standard output gets all 300, with
/// no warning, because it lost none. Break C6: the writer takes the lock with `lock`, and the
/// thread `log` waits for the reader, past the deadline.
#[test]
fn a_held_ring_keeps_256_lines_and_the_rest_go_on() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = server(&sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Json);
    let reader = pipe.logs();
    let hold = reader.hold();
    events(&dispatch, &sink, 300, "a line".to_string());
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::RingBusy), 44);
    assert_eq!(waiting(&pipe, Loss::RingBusy), 0);
    assert_eq!((reader.lost(), reader.backlog()), (44, 256));
    let draining = pipe.clone();
    let drained = bounded(&sink, "the drain", move || draining.drain(DEADLINE));
    assert_eq!(drained, Drained::Written);
    drop(hold);
    assert_eq!(sink.lines().len(), 300);
    assert!(warnings(&sink).is_empty());
}

/// Lines of 1 MiB and of 7 MiB under a held ring pin nothing (reviews LG-A-001 and LR-P-006).
/// Each is sent and written apart. While the ring is still held, no buffer of the pipe is alive,
/// the copies of the backlog take 64 KiB each, and each budget kept its bound. Once the reader lets
/// go, the ring holds the two copies, each with its mark. At each step of the ring, what it counts
/// stays within 4 MiB and covers the copies alive (review 7C-A-004). Break C7: the ring shares the
/// buffer of a long line, and the buffer of the pipe stays alive in the backlog.
#[test]
fn a_long_line_under_a_held_ring_pins_nothing() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = server(&sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let reader = pipe.logs();
    reader.arm();
    let hold = reader.hold();
    for size in [1 << 20, 7 << 20] {
        events(&dispatch, &sink, 1, "x".repeat(size));
        assert_eq!(pipe.drain(DEADLINE), Drained::Written, "{size}");
        assert_eq!(
            pipe.shared().live(),
            0,
            "{size}: a buffer of the pipe is alive"
        );
    }
    assert_eq!(reader.backlog(), 2);
    assert_eq!(reader.live(), 2 * 65_536);
    drop(hold);
    let watching = reader.clone();
    waits(&sink, "the backlog", move || watching.backlog() == 0);
    let read = newest(&reader);
    assert_eq!(read.lines().len(), 2);
    for entry in read.lines() {
        assert_eq!(entry.line().len(), 65_536);
        assert!(entry.line().ends_with(b" [cut at 64 KiB]\n"));
    }
    let steps = reader.seen();
    assert!(!steps.is_empty());
    for seen in steps {
        assert!(seen.accounted <= api::logs::Ring::BYTES, "{seen:?}");
        assert!(seen.live <= seen.accounted, "{seen:?}");
    }
}

/// Each refusal of an event counts once in the `lost` of the ring, and plain text never (review
/// LR-P-008). Each case asserts its own branch before the count of the ring: a target that the
/// pipe has no room for, a line past the pipe, a full pipe, plain text in the full pipe, the events
/// in the pipe when its reader goes, and an event after the thread `log` ended. Breaks C8: the
/// refusal of a target not counted; C9: a loss of the pipe not counted for the ring; C10: every
/// line of the pipe taken for an event, and plain text counts; C11: a line left in the pipe not
/// counted at its drop.
#[test]
fn each_refusal_counts_once_in_lost() {
    // A pipe of 64 octets: a target of 92, and a line of 200.
    let sink = Sink::new(true, Mode::Fine);
    let pipe = Pipe::with_bounds(
        Bounds {
            lines: 16,
            bytes: 64,
        },
        Bounds {
            lines: 16,
            bytes: 1 << 20,
        },
        sink.clone(),
    )
    .unwrap();
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let reader = pipe.logs();
    let wide = dispatch.clone();
    bounded(&sink, "a producer", move || {
        tracing::dispatcher::with_default(&wide, || {
            tracing::error!(
                target: "tadoru::a_target_of_one_hundred_octets_that_the_pipe_of_sixty_four_octets_has_no_room_for_at",
                "x"
            );
        });
    });
    assert_eq!(lost(&pipe, Loss::TooLarge), 1);
    assert_eq!(reader.lost(), 1);
    events(&dispatch, &sink, 1, "y".repeat(200));
    assert_eq!(lost(&pipe, Loss::TooLarge), 2);
    assert_eq!(reader.lost(), 2);
    assert!(pipe.shared().seen.lock().unwrap().is_empty());

    // A pipe of 2 lines that nobody reads yet.
    let (pipe, receiver, ring) = Pipe::unstarted(
        Bounds {
            lines: 2,
            bytes: 1 << 20,
        },
        Bounds {
            lines: 16,
            bytes: 1 << 20,
        },
    );
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let reader = pipe.logs();
    events(&dispatch, &sink, 3, "z".to_string());
    assert_eq!(lost(&pipe, Loss::QueueFull), 1);
    assert_eq!(reader.lost(), 1);
    pipe.print("setup token\n");
    assert_eq!(lost(&pipe, Loss::QueueFull), 2);
    assert_eq!(reader.lost(), 1, "plain text counted for the ring");
    drop(receiver);
    assert_eq!(lost(&pipe, Loss::WriterGone), 2);
    assert_eq!(reader.lost(), 3);
    drop(ring);

    // An event after the thread `log` ended.
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(16, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let reader = pipe.logs();
    pipe.shared().crash.store(true, Ordering::Relaxed);
    events(&dispatch, &sink, 1, "the one that ends it".to_string());
    let watching = reader.clone();
    waits(&sink, "the end of the thread log", move || {
        watching.stopped()
    });
    // The pipe answers that its reader is gone once the thread has dropped all that it held.
    assert_eq!(pipe.drain(DEADLINE), Drained::WriterGone);
    events(&dispatch, &sink, 1, "after".to_string());
    assert_eq!(lost(&pipe, Loss::WriterGone), 2);
    assert_eq!(reader.lost(), 2);
}

/// A thread `log` that ends in a panic stops the ring. Where a reader holds the ring then, the 10
/// lines of the backlog are lost, as `writer_gone` in the metric and in the `lost` of the ring, with
/// the line of the panic. Where the ring is free, they are in it. Each line sent is in the ring or
/// counted. Break C12: the writer of the ring dropped with no close by the thread `log`, and the
/// metric counts the line of the panic alone.
#[test]
fn a_dead_distributor_stops_the_ring() {
    for free in [false, true] {
        let sink = Sink::new(true, Mode::Fine);
        let pipe = queues(64, 1 << 20, &sink);
        let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
        let reader = pipe.logs();
        let mut hold = Some(reader.hold());
        events(&dispatch, &sink, 10, "waits".to_string());
        let watching = reader.clone();
        waits(&sink, "the backlog", move || watching.backlog() == 10);
        if free {
            hold = None;
            let watching = reader.clone();
            waits(&sink, "the ring", move || watching.backlog() == 0);
        }
        assert!(!reader.stopped());
        pipe.shared().crash.store(true, Ordering::Relaxed);
        events(&dispatch, &sink, 1, "the one that ends it".to_string());
        let watching = reader.clone();
        waits(&sink, "the end of the thread log", move || {
            watching.stopped()
        });
        // The ring stops before the thread counts what it discarded, and the pipe answers that its
        // reader is gone once the thread has dropped all that it held (review LR-7C-002).
        assert_eq!(pipe.drain(DEADLINE), Drained::WriterGone);
        // The read takes the lock, so the reader lets go first.
        drop(hold);
        let (newest, gone) = if free { (10, 1) } else { (0, 11) };
        assert_eq!(lost(&pipe, Loss::WriterGone), gone, "free {free}");
        assert_eq!(reader.lost(), gone, "free {free}");
        let in_ring = held(&reader).len();
        assert_eq!(in_ring, newest, "free {free}");
        assert_eq!(u64::try_from(in_ring).unwrap() + reader.lost(), 11);
    }
}

/// The setup token never reaches the ring: after a token and an event, the ring holds the event
/// alone, as seq 1. Break C13: plain text pushed to the ring, and it holds two lines.
#[test]
fn the_setup_token_never_reaches_the_ring() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    pipe.print("setup token: abc\n");
    log_at(&dispatch, &sink, tracing::Level::INFO);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let reader = pipe.logs();
    let read = newest(&reader);
    assert_eq!(held(&reader), [1]);
    let line = String::from_utf8_lossy(read.lines()[0].line()).into_owned();
    assert!(
        line.contains("an event") && !line.contains("setup token"),
        "{line}"
    );
    assert_eq!(reader.lost(), 0);
}

/// Each event reaches the ring or its count, in three phases that make each kind of loss happen by
/// construction (review LR-7C-001). First 8 producers send 400 events into a pipe of 64 lines
/// that no thread reads yet, so most count as `queue_full`. Then the thread `log` starts with the
/// ring held, and 320 short events come in bursts of 32 that the pipe takes whole, so the backlog
/// of 256 overflows into `ring_busy`. Then the reader lets go, and 8 producers send 200 more. The
/// lines in the ring and those lost add up to the 920 sent, and the lost ones are the
/// `ring_busy`, `queue_full` and `too_large` of the run. Break C9b: a loss in the pipe not counted
/// for the ring.
#[test]
fn each_event_reaches_the_ring_or_its_count() {
    let sink = Sink::new(true, Mode::Fine);
    let lines = Bounds {
        lines: 64,
        bytes: 16_384,
    };
    let (pipe, receiver, ring) = Pipe::unstarted(lines, lines);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let reader = pipe.logs();
    let hold = reader.hold();
    let concurrent = |phase: &'static str, each: usize| {
        let producers: Vec<_> = (0..8_u64)
            .map(|thread| {
                let dispatch = dispatch.clone();
                let mut draws = Draws(thread + 1);
                std::thread::spawn(move || {
                    tracing::dispatcher::with_default(&dispatch, || {
                        for i in 0..each {
                            let size = usize::try_from(10 + draws.next(300)).unwrap();
                            tracing::error!(
                                target: "tadoru::test",
                                "{phase} {thread}-{i} {}",
                                "x".repeat(size)
                            );
                        }
                    });
                })
            })
            .collect();
        bounded(&sink, "the producers", move || {
            producers
                .into_iter()
                .for_each(|producer| producer.join().unwrap());
        });
    };
    concurrent("first", 50);
    assert!(lost(&pipe, Loss::QueueFull) >= 400 - 64);
    pipe.spawn(receiver, ring, sink.clone()).unwrap();
    handed(&pipe, &sink);
    let full = lost(&pipe, Loss::QueueFull);
    for _ in 0..10 {
        events(&dispatch, &sink, 32, "second".to_string());
        handed(&pipe, &sink);
    }
    assert_eq!(
        lost(&pipe, Loss::QueueFull),
        full,
        "a burst did not fit the pipe"
    );
    // The backlog of 256 takes 320 events at most, whatever of the first phase came through.
    assert!(lost(&pipe, Loss::RingBusy) >= 320 - 256);
    drop(hold);
    let watching = reader.clone();
    waits(&sink, "the backlog", move || watching.backlog() == 0);
    concurrent("third", 25);
    handed(&pipe, &sink);
    let watching = reader.clone();
    waits(&sink, "the backlog", move || watching.backlog() == 0);
    let in_ring = u64::try_from(held(&reader).len()).unwrap();
    let newest = newest(&reader).newest().map_or(0, api::logs::Seq::value);
    assert_eq!(in_ring, newest, "no line left the ring");
    assert_eq!(newest + reader.lost(), 920);
    assert_eq!(
        reader.lost(),
        lost(&pipe, Loss::RingBusy) + lost(&pipe, Loss::QueueFull) + lost(&pipe, Loss::TooLarge)
    );
}

/// The messages of the lines that the ring holds, oldest first.
fn messages(reader: &Reader) -> Vec<String> {
    let mut lines: Vec<String> = newest(reader)
        .lines()
        .iter()
        .map(|entry| String::from_utf8_lossy(entry.line()).into_owned())
        .collect();
    lines.reverse();
    lines
}

/// Log through `dispatch` on a thread of its own, then wait until standard output wrote `count`
/// lines, so every event of `logging` reached the thread `log` and the ring.
fn logged_lines(dispatch: &Dispatch, sink: &Sink, count: usize, logging: fn()) {
    let dispatch = dispatch.clone();
    bounded(sink, "a producer", move || {
        tracing::dispatcher::with_default(&dispatch, logging);
    });
    let lines = sink.clone();
    waits(sink, "standard output", move || {
        lines.lines().len() >= count
    });
}

/// The log of a pipe of a test under the filter `value` of `TADORU_LOG`, in `format`.
fn logged_by(pipe: &Pipe, value: &str, format: LogFormat) -> (Dispatch, crate::logging::Log) {
    let filter = crate::logging::env_filter(Some(value)).0;
    assert!(filter.is_some(), "{value} reads as a filter");
    let (subscriber, log) =
        crate::logging::build_from(filter, None, (LogLevel::Info, format), pipe.clone());
    crate::logging::registered_beside();
    let dispatch = Dispatch::new(subscriber);
    pipe.shared().dispatch.set(dispatch.downgrade()).unwrap();
    (dispatch, log)
}

/// Whether the ring holds a line with `case`, and standard output wrote it, for the message of a
/// failed assert.
fn seen(held: &[String], written: &str, case: &str) -> (bool, bool) {
    (
        held.iter().any(|line| line.contains(case)),
        written.contains(case),
    )
}

/// The ring takes the events of the crates of the server alone (task 8s, kind K7, reviews
/// LR-8S3-001 and LS4-A-002), in both forms, under a filter that names `hyper`, so its spans exist.
/// An event of `tadoru` inside a span of `hyper`, a root event while that span is current, an event
/// with an explicit parent of `tadoru` while it is current, an event with an explicit parent of
/// `hyper` outside any span and inside a span of `tadoru`, an event of `rustls`, and a record of
/// the `log` bridge from `rustls` stay out of the ring, and standard output writes each. The
/// allowed controls: the same event of `tadoru` in a span of `tadoru`, and with no span, reach the
/// ring. Breaks: the target of the event alone, with no spans read; the scope read and not the
/// current span; the current span read and not the scope.
#[test]
fn the_ring_takes_the_events_of_the_server_alone() {
    for format in [LogFormat::Text, LogFormat::Json] {
        let sink = Sink::new(true, Mode::Fine);
        let pipe = queues(64, 1 << 20, &sink);
        let (dispatch, _log) = logged_by(&pipe, "info,hyper=info", format);
        let reader = pipe.logs();
        logged_lines(&dispatch, &sink, 9, || {
            let foreign = tracing::info_span!(target: "hyper::proto", "a request of hyper");
            let ours = tracing::info_span!(target: "tadoru::api", "a request of the server");
            assert!(!foreign.is_disabled(), "the filter names hyper");
            tracing::error!(target: "tadoru::test", "allowed with no span");
            ours.in_scope(|| tracing::error!(target: "tadoru::test", "allowed in a span of ours"));
            foreign.in_scope(|| {
                tracing::error!(target: "tadoru::test", "refused in a span of hyper");
                tracing::error!(target: "tadoru::test", parent: None, "refused as a root event");
                tracing::error!(target: "tadoru::test", parent: &ours, "refused with a parent of ours");
            });
            tracing::error!(target: "tadoru::test", parent: &foreign, "refused with a parent of hyper");
            ours.in_scope(|| {
                tracing::error!(target: "tadoru::test", parent: &foreign, "refused with a parent of hyper in ours");
            });
            tracing::error!(target: "rustls::conn", "refused of rustls");
            tracing::error!(target: "log", { log.target = "rustls::conn" }, "refused of the bridge");
        });
        let held = messages(&reader);
        assert_eq!(held.len(), 2, "{format:?}: {held:?}");
        assert!(
            held[0].contains("allowed with no span"),
            "{format:?}: {held:?}"
        );
        assert!(
            held[1].contains("allowed in a span of ours"),
            "{format:?}: {held:?}"
        );
        assert!(
            held.iter().all(|line| !line.contains("refused")),
            "{held:?}"
        );
        let written = sink.text();
        for case in [
            "refused in a span of hyper",
            "refused as a root event",
            "refused with a parent of ours",
            "refused with a parent of hyper",
            "refused with a parent of hyper in ours",
            "refused of rustls",
            "refused of the bridge",
        ] {
            assert!(written.contains(case), "{format:?} {case}: {written}");
        }
    }
}

/// Under a bare `debug` or `trace`, of `log_level` or of `TADORU_LOG`, the spans of the libraries
/// do not exist, so an event of the server that runs inside one, as the warning of a ticket key
/// does in the handshake that the driver of quinn polls in its `debug` span `drive`, reaches the
/// ring, in both forms, with no field of that span (task 8s, review LS4-001). The span of h2 at
/// `trace` and an explicit parent of quinn too. A warning of quinn in the span stays out of the
/// ring, and standard output writes it. Breaks: the cap that lets every span through; the cap that
/// holds the spans of the server.
#[test]
fn an_event_of_the_server_in_a_span_of_a_library_reaches_the_ring_under_a_bare_level() {
    let settings: [(&str, Option<&str>, LogLevel); 4] = [
        ("log_level debug", None, LogLevel::Debug),
        ("log_level trace", None, LogLevel::Trace),
        ("TADORU_LOG=debug", Some("debug"), LogLevel::Info),
        ("TADORU_LOG=trace", Some("trace"), LogLevel::Info),
    ];
    for (name, value, level) in settings {
        for format in [LogFormat::Text, LogFormat::Json] {
            let sink = Sink::new(true, Mode::Fine);
            let pipe = queues(64, 1 << 20, &sink);
            let (dispatch, _log) = match value {
                Some(value) => logged_by(&pipe, value, format),
                None => logged(&pipe, level, format),
            };
            let reader = pipe.logs();
            logged_lines(&dispatch, &sink, 5, || {
                let ours = tracing::info_span!(target: "tadoru::listeners", "a door of the server", door = 4);
                // A marker that no time stamp can hold: digits alone can, as `.077771Z`.
                let drive =
                    tracing::debug_span!(target: "quinn::connection", "drive", id = "conn-q7777");
                let frames =
                    tracing::trace_span!(target: "h2::proto", "Connection", peer = "hunter2");
                assert!(!ours.is_disabled(), "the span of the server is enabled");
                assert!(drive.is_disabled(), "no span of quinn");
                assert!(frames.is_disabled(), "no span of h2");
                drive.in_scope(|| {
                    tracing::warn!(target: "tadoru::tickets", "allowed in the span of quinn");
                    tracing::warn!(target: "quinn::connection", "refused of quinn in its span");
                });
                frames.in_scope(
                    || tracing::error!(target: "tadoru::test", "allowed in a span of h2"),
                );
                tracing::warn!(target: "tadoru::test", parent: &drive, "allowed with a parent of quinn");
                ours.in_scope(
                    || tracing::warn!(target: "tadoru::test", "allowed in a span of ours"),
                );
            });
            let held = messages(&reader);
            let written = sink.text();
            for case in [
                "allowed in the span of quinn",
                "allowed in a span of h2",
                "allowed with a parent of quinn",
                "allowed in a span of ours",
            ] {
                assert_eq!(
                    seen(&held, &written, case),
                    (true, true),
                    "{name} {format:?} {case}: {held:?}"
                );
            }
            assert_eq!(
                seen(&held, &written, "refused of quinn in its span"),
                (false, true),
                "{name} {format:?}: {held:?}"
            );
            for line in &held {
                assert!(!line.contains("drive"), "{name} {format:?}: {line}");
                assert!(!line.contains("conn-q7777"), "{name} {format:?}: {line}");
                assert!(!line.contains("hunter2"), "{name} {format:?}: {line}");
            }
            assert!(
                held.iter()
                    .any(|line| line.contains("a door of the server") && line.contains('4')),
                "{name} {format:?}: the span of the server is in its line: {held:?}"
            );
        }
    }
}

/// A filter that names a library, or that has a directive of a span, keeps the spans of the
/// libraries, as the operator asked: an event of the server inside such a span stays out of the
/// ring and goes to standard output with the span, in both forms (task 8s, review LS4-001). The
/// control: the same event with no span reaches the ring. Break: the ring rule that reads no span.
#[test]
fn an_event_in_a_span_that_the_filter_asked_for_stays_out_of_the_ring() {
    for value in [
        "info,quinn=debug",
        "warn,quinn::connection=debug",
        "debug,[drive]=trace",
    ] {
        for format in [LogFormat::Text, LogFormat::Json] {
            let sink = Sink::new(true, Mode::Fine);
            let pipe = queues(64, 1 << 20, &sink);
            let (dispatch, _log) = logged_by(&pipe, value, format);
            let reader = pipe.logs();
            let enabled = tracing::dispatcher::with_default(&dispatch, || {
                !tracing::debug_span!(target: "quinn::connection", "drive", id = 7_777)
                    .is_disabled()
            });
            assert!(enabled, "{value}: the span of quinn is enabled");
            logged_lines(&dispatch, &sink, 2, || {
                let drive = tracing::debug_span!(target: "quinn::connection", "drive", id = 7_777);
                assert!(!drive.is_disabled(), "the span of quinn is enabled");
                tracing::warn!(target: "tadoru::test", "allowed with no span");
                drive.in_scope(
                    || tracing::warn!(target: "tadoru::tickets", "refused in the span of quinn"),
                );
            });
            let held = messages(&reader);
            let written = sink.text();
            assert_eq!(
                seen(&held, &written, "allowed with no span"),
                (true, true),
                "{value} {format:?}: {held:?}"
            );
            assert_eq!(
                seen(&held, &written, "refused in the span of quinn"),
                (false, true),
                "{value} {format:?}: {held:?}"
            );
            assert!(written.contains("drive"), "{value} {format:?}: {written}");
        }
    }
}

/// The marks of an event are put back after an event inside it (task 8s, review LS4-A-003): a
/// `with_event` inside another sets its own target and its own word on the ring, and the outer
/// writer still reads its own after it. Break: the marks of the outer event cleared, not put back,
/// after the inner one.
#[test]
fn the_marks_of_an_event_come_back_after_an_event_inside_it() {
    let take = || {
        (
            super::super::LOG_TARGET.with(|own| own.borrow_mut().take()),
            super::super::RING_TAKES.with(std::cell::Cell::take),
        )
    };
    let (inner, outer) =
        super::super::with_event(Some(String::from("rustls::conn")), false, || {
            let inner = super::super::with_event(Some(String::from("tadoru::test")), true, take);
            (inner, take())
        });
    assert_eq!(inner, (Some(String::from("tadoru::test")), Some(true)));
    assert_eq!(outer, (Some(String::from("rustls::conn")), Some(false)));
    let inner = super::super::with_event(None, true, take);
    assert_eq!(
        inner,
        (None, Some(true)),
        "an inner event with no target of its own"
    );
    assert_eq!(
        take(),
        (None, None),
        "no mark is left after the outer event"
    );
}

/// An event logged in the `Debug` of a field of another event goes to no subscriber, because
/// tracing does not enter a dispatcher again from inside it. The outer events keep their own marks:
/// an event of rustls whose field logs an event of `tadoru` stays out of the ring, and an event of
/// `tadoru` whose field logs one of rustls reaches it, in both forms (task 8s, review LS4-A-003).
/// Break: a mark taken from the field rather than the event.
#[test]
fn an_event_inside_the_debug_of_a_field_leaves_the_marks_of_the_outer_one() {
    struct Logs(&'static str, &'static str);
    impl std::fmt::Debug for Logs {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self.0 {
                "rustls" => tracing::error!(target: "rustls::conn", "{}", self.1),
                _ => tracing::error!(target: "tadoru::test", "{}", self.1),
            }
            f.write_str("a field")
        }
    }
    for format in [LogFormat::Text, LogFormat::Json] {
        let sink = Sink::new(true, Mode::Fine);
        let pipe = queues(64, 1 << 20, &sink);
        let (dispatch, _log) = logged(&pipe, LogLevel::Info, format);
        let reader = pipe.logs();
        logged_lines(&dispatch, &sink, 2, || {
            tracing::error!(target: "rustls::conn", field = ?Logs("tadoru", "inside rustls"), "refused around tadoru");
            tracing::error!(target: "tadoru::test", field = ?Logs("rustls", "inside tadoru"), "allowed around rustls");
        });
        let held = messages(&reader);
        let written = sink.text();
        assert_eq!(
            seen(&held, &written, "allowed around rustls"),
            (true, true),
            "{format:?}: {held:?}"
        );
        assert_eq!(
            seen(&held, &written, "refused around tadoru"),
            (false, true),
            "{format:?}: {held:?}"
        );
        assert!(
            !written.contains("inside rustls") && !written.contains("inside tadoru"),
            "{format:?}: {written}"
        );
    }
}

/// The list of the crates of the server is the list of the members of the workspace, by the name
/// of each crate as a target names it.
#[test]
fn the_crates_of_the_server_are_the_members_of_the_workspace() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut manifests = vec![root.join("tadoru/Cargo.toml")];
    for entry in std::fs::read_dir(root.join("crates")).unwrap() {
        let manifest = entry.unwrap().path().join("Cargo.toml");
        if manifest.is_file() {
            manifests.push(manifest);
        }
    }
    let mut members: Vec<String> = manifests
        .iter()
        .map(|manifest| {
            let text = std::fs::read_to_string(manifest).unwrap();
            let table: toml::Table = toml::from_str(&text).unwrap();
            table["package"]["name"].as_str().unwrap().replace('-', "_")
        })
        .collect();
    members.sort();
    let mut listed: Vec<String> = crate::logging::SERVER_CRATES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    listed.sort();
    assert_eq!(listed, members);
}

/// The ring keeps `at_ms` in UTC whatever the zone of the lines, so the filters of the route never
/// depend on a time zone. Only the text of the line shows the local time (`log_local_time`,
/// task 12). Break: the offset added to `at_ms`, and it is 11 hours early.
#[test]
fn the_ring_keeps_at_ms_in_utc_under_a_local_zone() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(64, 1 << 20, &sink);
    let (dispatch, log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    log.zone().set(Some(-11 * 3600));
    let before = now_ms();
    log_at(&dispatch, &sink, tracing::Level::INFO);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let after = now_ms();
    let snapshot = newest(&pipe.logs());
    let [entry] = snapshot.lines() else {
        panic!("one line in the ring")
    };
    assert!(
        (before..=after).contains(&entry.at_ms()),
        "{}",
        entry.at_ms()
    );
    let text = String::from_utf8_lossy(entry.line());
    let stamp = text.split(' ').next().unwrap();
    assert!(stamp.ends_with("-11:00"), "{stamp}");
}
