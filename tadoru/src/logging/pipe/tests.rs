//! The queue of the log, with a sink that a test can hold shut. Each step that a broken queue can
//! make wait runs on a thread of its own, with a deadline, and a miss opens the sink and fails the
//! test, so no test holds the run.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Condvar, Mutex};

use config::{LogFormat, LogLevel};
use tracing::Dispatch;
use tracing_subscriber::EnvFilter;

use super::*;

/// The deadline of each step that can wait.
const DEADLINE: Duration = Duration::from_secs(10);

/// How a [`Sink`] takes a write.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// It keeps the bytes.
    Fine,
    /// It refuses each write, as a pipe with no reader does.
    Broken,
    /// It takes half of the next write, then refuses the rest, then keeps the bytes again.
    Cut,
    /// The second half of [`Mode::Cut`].
    CutRest,
    /// It panics.
    Panics,
    /// It takes at most 3 bytes of each write.
    Short,
    /// It refuses a write of the warning of a loss, and keeps the rest.
    RefusesWarning,
    /// It keeps the bytes, and its flush fails.
    FlushFails,
    /// It refuses each write, and its flush fails.
    Down,
}

/// Whether a [`Sink`] takes writes: open, or for the next `permits` writes.
struct Gate {
    open: bool,
    permits: usize,
}

/// What a [`Sink`] shares between its clones.
struct Inner {
    written: Mutex<Vec<u8>>,
    gate: Mutex<Gate>,
    turned: Condvar,
    entered: Mutex<mpsc::Sender<()>>,
    entries: Mutex<Receiver<()>>,
    mode: Mutex<Mode>,
}

/// A standard output that keeps what it gets, and that a test can hold shut. A write into a shut
/// sink says that it entered, then waits until the test opens it or allows writes, for the
/// deadline at most.
#[derive(Clone)]
struct Sink(Arc<Inner>);

impl Sink {
    fn new(open: bool, mode: Mode) -> Self {
        let (entered, entries) = mpsc::channel();
        Self(Arc::new(Inner {
            written: Mutex::new(Vec::new()),
            gate: Mutex::new(Gate { open, permits: 0 }),
            turned: Condvar::new(),
            entered: Mutex::new(entered),
            entries: Mutex::new(entries),
            mode: Mutex::new(mode),
        }))
    }

    fn shut() -> Self {
        Self::new(false, Mode::Fine)
    }

    fn set(&self, open: bool) {
        self.0.gate.lock().unwrap().open = open;
        self.0.turned.notify_all();
    }

    /// Let the next `writes` writes of a shut sink through.
    fn allow(&self, writes: usize) {
        self.0.gate.lock().unwrap().permits += writes;
        self.0.turned.notify_all();
    }

    /// Wait until the thread of the log is held in a write.
    fn entered(&self) {
        if self
            .0
            .entries
            .lock()
            .unwrap()
            .recv_timeout(DEADLINE)
            .is_err()
        {
            self.set(true);
            panic!("the thread of the log did not reach the sink");
        }
    }

    fn turn(&self, mode: Mode) {
        *self.0.mode.lock().unwrap() = mode;
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.written.lock().unwrap().clone()).unwrap()
    }

    fn lines(&self) -> Vec<String> {
        self.text().lines().map(unshaded).collect()
    }
}

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let gate = self.0.gate.lock().unwrap();
        let shut = |gate: &mut Gate| !gate.open && gate.permits == 0;
        let mut gate = gate;
        if shut(&mut gate) {
            let _ = self.0.entered.lock().unwrap().send(());
        }
        let mut gate = self
            .0
            .turned
            .wait_timeout_while(gate, DEADLINE, |gate| shut(gate))
            .unwrap()
            .0;
        if !gate.open && gate.permits > 0 {
            gate.permits -= 1;
        }
        drop(gate);
        let mut mode = self.0.mode.lock().unwrap();
        match *mode {
            Mode::Fine | Mode::FlushFails => {
                self.0.written.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            Mode::Short => {
                let taken = bytes.len().min(3);
                self.0
                    .written
                    .lock()
                    .unwrap()
                    .extend_from_slice(&bytes[..taken]);
                Ok(taken)
            }
            Mode::RefusesWarning if String::from_utf8_lossy(bytes).contains(WARNING) => {
                Err(io::Error::other("the disk is full"))
            }
            Mode::RefusesWarning => {
                self.0.written.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            Mode::Broken | Mode::Down => Err(io::ErrorKind::BrokenPipe.into()),
            Mode::Cut => {
                *mode = Mode::CutRest;
                let half = bytes.len() / 2;
                self.0
                    .written
                    .lock()
                    .unwrap()
                    .extend_from_slice(&bytes[..half]);
                Ok(half)
            }
            Mode::CutRest => {
                *mode = Mode::Fine;
                Err(io::Error::other("the disk is full"))
            }
            Mode::Panics => panic!("a sink that panics"),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match *self.0.mode.lock().unwrap() {
            Mode::FlushFails | Mode::Down => Err(io::Error::other("the disk is full")),
            _ => Ok(()),
        }
    }
}

/// `line` without the colors of the text form.
fn unshaded(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(one) = chars.next() {
        if one == '\u{1b}' {
            chars.by_ref().find(|&mark| mark == 'm');
        } else {
            out.push(one);
        }
    }
    out
}

/// Run `work` on a thread of its own and give its result within the deadline. A miss opens `sink`,
/// so nothing stays held, and fails the test.
fn bounded<T: Send + 'static>(
    sink: &Sink,
    what: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(work());
    });
    match result.recv_timeout(DEADLINE) {
        Ok(value) => value,
        Err(_) => {
            sink.set(true);
            panic!("{what} did not end within {DEADLINE:?}");
        }
    }
}

/// Put `text` in the queue, as the log puts a line.
fn put(pipe: &Pipe, text: &str) {
    let mut line = pipe.make_writer();
    let _ = line.write_all(text.as_bytes());
}

/// Put each of `texts` in the queue on a thread of its own, with the deadline.
fn put_all(pipe: &Pipe, sink: &Sink, texts: Vec<String>) {
    let pipe = pipe.clone();
    bounded(sink, "a producer", move || {
        for text in &texts {
            put(&pipe, text);
        }
    });
}

/// A pipe and a queue of `log-out` of the same bounds.
fn queues(lines: usize, bytes: usize, sink: &Sink) -> Pipe {
    Pipe::with_bounds(
        Bounds { lines, bytes },
        Bounds { lines, bytes },
        sink.clone(),
    )
    .unwrap()
}

/// A pipe of the bounds of the server, which a test does not fill, and a queue of `log-out` of
/// `lines` and `bytes`, so each line that does not fit is lost at standard output alone.
fn outlet(lines: usize, bytes: usize, sink: &Sink) -> Pipe {
    Pipe::with_bounds(
        Bounds {
            lines: LINES,
            bytes: BYTES,
        },
        Bounds { lines, bytes },
        sink.clone(),
    )
    .unwrap()
}

/// Wait until the thread `log` handed every line of the pipe on: the pipe then holds no
/// reservation, and each line that a sink refused is counted.
fn handed(pipe: &Pipe, sink: &Sink) {
    let probing = pipe.clone();
    bounded(sink, "the thread log", move || {
        while probing.shared().pipe.reserved() > 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
}

/// Wait, with the deadline, until `probe` holds of the pipe.
fn until(pipe: &Pipe, sink: &Sink, what: &str, probe: impl Fn(&Shared) -> bool + Send + 'static) {
    let probing = pipe.clone();
    bounded(sink, what, move || {
        while !probe(probing.shared()) {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
}

/// A drain for at most `bound` on a thread of its own, whose answer the test reads.
fn draining_for(pipe: &Pipe, bound: Duration) -> Receiver<Drained> {
    let (done, answer) = mpsc::channel();
    let pipe = pipe.clone();
    std::thread::spawn(move || {
        let _ = done.send(pipe.drain(bound));
    });
    answer
}

/// The lines lost for every reason.
fn lost_in_all(pipe: &Pipe) -> usize {
    let lost: u64 = Loss::ALL.into_iter().map(|loss| lost(pipe, loss)).sum();
    usize::try_from(lost).unwrap()
}

fn lost(pipe: &Pipe, loss: Loss) -> u64 {
    pipe.shared().total[loss.index()].load(Ordering::Relaxed)
}

fn waiting(pipe: &Pipe, loss: Loss) -> u64 {
    pipe.shared().pending[loss.index()].load(Ordering::Relaxed)
}

/// A drain on a thread of its own, whose answer the test reads.
fn draining(pipe: &Pipe) -> Receiver<Drained> {
    draining_for(pipe, DEADLINE)
}

/// A log of the form `format` at `level` that writes into `pipe`, whose subscriber the thread of
/// the log also writes its warning through.
fn logged(pipe: &Pipe, level: LogLevel, format: LogFormat) -> (Dispatch, crate::logging::Log) {
    let (subscriber, log) = crate::logging::build_from(None, None, (level, format), pipe.clone());
    crate::logging::registered_beside();
    let dispatch = Dispatch::new(subscriber);
    pipe.shared().dispatch.set(dispatch.downgrade()).unwrap();
    (dispatch, log)
}

/// Log each of `messages` at `info` through `dispatch`, on a thread of its own.
fn log_all(dispatch: &Dispatch, sink: &Sink, messages: &[&'static str]) {
    let dispatch = dispatch.clone();
    let messages = messages.to_vec();
    bounded(sink, "a producer", move || {
        tracing::dispatcher::with_default(&dispatch, || {
            for message in messages {
                tracing::error!(target: "tadoru::test", "{message}");
            }
        });
    });
}

const WARNING: &str = "the log dropped lines, because standard output did not take them";

/// The JSON objects of `sink` that hold the warning of a loss.
fn warnings(sink: &Sink) -> Vec<serde_json::Value> {
    sink.lines()
        .iter()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|line| line["message"] == WARNING)
        .collect()
}

/// A drain waits until the thread of the log wrote what was queued before it. While the sink is
/// held, it does not answer; once the sink opens, it says `Written`, and the sink holds every line,
/// byte for byte. Break: a drain that answers once its piece is in the queue.
#[test]
fn a_drain_waits_for_the_lines_before_it() {
    let sink = Sink::shut();
    let pipe = queues(16, 1 << 20, &sink);
    put(&pipe, "one\n");
    sink.entered();
    put(&pipe, "two\n");
    let answer = draining(&pipe);
    assert!(
        answer.recv_timeout(Duration::from_millis(300)).is_err(),
        "the drain answered while the sink was held"
    );
    sink.set(true);
    assert_eq!(answer.recv_timeout(DEADLINE), Ok(Drained::Written));
    assert_eq!(sink.text(), "one\ntwo\n");
}

/// A pipe of 4 lines that the thread `log` does not take yet takes 4 lines and drops the next 5
/// whole, as `queue_full`, on the thread that logs and without a wait. Its bytes are not the limit.
/// Once `log` runs, the 4 lines reach standard output. Break: a `send` that waits for room, and
/// the producer misses its deadline.
#[test]
fn a_full_pipe_drops_new_lines() {
    let sink = Sink::new(true, Mode::Fine);
    let (pipe, receiver, ring) = Pipe::unstarted(
        Bounds {
            lines: 4,
            bytes: 1 << 20,
        },
        Bounds {
            lines: 16,
            bytes: 1 << 20,
        },
    );
    put_all(&pipe, &sink, (0..9).map(|i| format!("{i}\n")).collect());
    assert_eq!(lost(&pipe, Loss::QueueFull), 5);
    assert_eq!(pipe.shared().pipe.full_bytes.load(Ordering::Relaxed), 0);
    pipe.spawn(receiver, ring, sink.clone()).unwrap();
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(sink.text(), "0\n1\n2\n3\n");
    assert_eq!(lost(&pipe, Loss::StdoutFull), 0);
}

/// A queue of `log-out` of 4 lines, with one more in the hands of `log-out`, takes 4 lines and
/// drops the next 5 whole, as `stdout_full`, while the pipe is not full. Its bytes are not the
/// limit. Break: the loss of a full queue of `log-out` counted as `queue_full`.
#[test]
fn a_full_queue_of_standard_output_drops_new_lines() {
    let sink = Sink::shut();
    let pipe = outlet(4, 1 << 20, &sink);
    put(&pipe, "0\n");
    sink.entered();
    put_all(&pipe, &sink, (1..10).map(|i| format!("{i}\n")).collect());
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 5);
    assert_eq!(lost(&pipe, Loss::QueueFull), 0);
    assert_eq!(pipe.shared().out.full_bytes.load(Ordering::Relaxed), 0);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(sink.text(), "0\n1\n2\n3\n4\n");
}

/// A queue of `log-out` of 4 KiB, with a line of 1 KiB in the hands of `log-out`, takes 3 more such
/// lines and drops the rest as `stdout_full`, while 60 of its 64 lines are free. The pipe gave back
/// the bytes of each line. Break: no check of the bytes, and 6 lines are queued.
#[test]
fn a_full_queue_of_bytes_drops_new_lines() {
    let sink = Sink::shut();
    let pipe = outlet(64, 4096, &sink);
    let kib = |mark: char| format!("{}\n", mark.to_string().repeat(1023));
    put(&pipe, &kib('a'));
    sink.entered();
    put_all(&pipe, &sink, "bcdefg".chars().map(kib).collect());
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 3);
    assert_eq!(pipe.shared().out.full_bytes.load(Ordering::Relaxed), 3);
    assert_eq!(pipe.shared().out.reserved(), 4096);
    assert_eq!(pipe.shared().pipe.reserved(), 0);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(
        sink.text(),
        ["a", "b", "c", "d"]
            .map(|mark| kib(mark.chars().next().unwrap()))
            .concat()
    );
    assert_eq!(pipe.shared().reserved(), 0);
}

/// A small random generator, so that a failure repeats with its seed.
struct Draws(u64);

impl Draws {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }
}

/// 8 threads put lines of random size near the bound at once. The bytes reserved in the pipe and in
/// the queue of `log-out` never pass their bound, at any moment, and each line is written or
/// counted as lost, once. Break: a reservation that adds first and takes back a refusal after, and
/// the most reserved passes the bound.
#[test]
fn reservations_never_pass_the_bound() {
    for round in 0..20_u64 {
        let sink = Sink::shut();
        let pipe = queues(64, 4096, &sink);
        let producers: Vec<_> = (0..8_u64)
            .map(|thread| {
                let mut draws = Draws(round * 31 + thread + 1);
                (0..100)
                    .map(|i| {
                        let size = usize::try_from(100 + draws.next(1400)).unwrap();
                        format!("{thread}-{i} {}\n", "x".repeat(size))
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let sent: usize = producers.iter().map(Vec::len).sum();
        let handles: Vec<_> = producers
            .into_iter()
            .map(|texts| {
                let pipe = pipe.clone();
                std::thread::spawn(move || texts.iter().for_each(|text| put(&pipe, text)))
            })
            .collect();
        std::thread::sleep(Duration::from_millis(5));
        sink.set(true);
        bounded(&sink, "the producers", move || {
            handles
                .into_iter()
                .for_each(|handle| handle.join().unwrap());
        });
        assert_eq!(pipe.drain(DEADLINE), Drained::Written);
        for budget in [&pipe.shared().pipe, &pipe.shared().out] {
            let high = budget.high.load(Ordering::Relaxed);
            assert!(high <= 4096, "round {round}: {high} bytes reserved at once");
        }
        let written = sink.lines().len();
        assert_eq!(written + lost_in_all(&pipe), sent, "round {round}");
        assert_eq!(pipe.shared().reserved(), 0, "round {round}");
    }
}

/// After a loss, the thread writes one warning with the exact count, once the queue has room, in
/// the form of the log, and never twice for one loss. Breaks: no take of the count after the
/// warning (a second warning); a warning sent through the queue (it is lost or comes late).
#[test]
fn a_loss_gives_one_warning_with_its_count() {
    for format in [LogFormat::Json, LogFormat::Text] {
        let sink = Sink::shut();
        let pipe = outlet(4, 1 << 20, &sink);
        let (dispatch, _log) = logged(&pipe, LogLevel::Info, format);
        log_all(&dispatch, &sink, &["zero"]);
        sink.entered();
        log_all(
            &dispatch,
            &sink,
            &["a", "b", "c", "d", "e", "f", "g", "h", "i"],
        );
        handed(&pipe, &sink);
        sink.set(true);
        assert_eq!(pipe.drain(DEADLINE), Drained::Written);
        log_all(&dispatch, &sink, &["after"]);
        assert_eq!(pipe.drain(DEADLINE), Drained::Written);
        match format {
            LogFormat::Json => {
                let found = warnings(&sink);
                assert_eq!(found.len(), 1, "{:?}", sink.lines());
                assert_eq!(found[0]["level"], "WARN");
                assert_eq!(found[0]["stdout_full"], 5);
                assert_eq!(found[0]["queue_full"], 0);
                assert_eq!(found[0]["too_large"], 0);
                assert_eq!(found[0]["write_failed"], 0);
            }
            LogFormat::Text => {
                let lines = sink.lines();
                let found: Vec<_> = lines.iter().filter(|line| line.contains(WARNING)).collect();
                assert_eq!(found.len(), 1, "{lines:?}");
                assert!(found[0].contains("WARN"), "{lines:?}");
                assert!(
                    found[0].contains("stdout_full=5 queue_full=0 too_large=0 write_failed=0"),
                    "{lines:?}"
                );
            }
        }
        assert_eq!(waiting(&pipe, Loss::StdoutFull), 0);
    }
}

/// A warning that the filter hides leaves the count as it was, and the counter of the start holds
/// it too. Once the level shows warnings, the next drain writes one warning with the whole count.
/// The same holds for a filter that leaves out the target of the log. Break: take the count before
/// the check that the warning was written, and the later warning says 0 or never comes.
#[test]
fn a_hidden_warning_keeps_its_count() {
    let sink = Sink::shut();
    let pipe = outlet(4, 1 << 20, &sink);
    let (dispatch, log) = logged(&pipe, LogLevel::Error, LogFormat::Json);
    log_all(&dispatch, &sink, &["zero"]);
    sink.entered();
    log_all(&dispatch, &sink, &["a", "b", "c", "d", "e", "f", "g"]);
    handed(&pipe, &sink);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert!(warnings(&sink).is_empty(), "{:?}", sink.lines());
    assert_eq!(waiting(&pipe, Loss::StdoutFull), 3);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 3);

    // Each reload runs under the subscriber of the test. With one subscriber alive, `tracing`
    // rebuilds the interest of each callsite from the subscriber of the thread that reloads, and
    // this thread has none of its own.
    let reload = |filter: &str| {
        tracing::dispatcher::with_default(&dispatch, || {
            log.reload(EnvFilter::new(filter)).unwrap();
        });
    };
    reload("warn,tadoru::logging=off");
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert!(warnings(&sink).is_empty(), "{:?}", sink.lines());
    assert_eq!(waiting(&pipe, Loss::StdoutFull), 3);

    reload("warn");
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let found = warnings(&sink);
    assert_eq!(found.len(), 1, "{:?}", sink.lines());
    assert_eq!(found[0]["stdout_full"], 3);
    assert_eq!(waiting(&pipe, Loss::StdoutFull), 0);
}

/// With one line of room, the room for a warning never comes before the drain, so the drain writes
/// it, on the thread `log-out` and outside the queue, before it answers. The queue of `log-out` is
/// full when the barrier comes, so the barrier takes a slot of its own there. The sink holds the
/// write of the warning, and the drain does not answer meanwhile. Breaks: the warning sent through
/// the queue, or written after the answer, and the drain answers while the warning is held; a
/// queue of `log-out` with no slot for a barrier, and the barrier never passes.
#[test]
fn a_drain_writes_the_warning_before_it_answers() {
    let sink = Sink::shut();
    let pipe = outlet(1, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Json);
    log_all(&dispatch, &sink, &["zero"]);
    sink.entered();
    log_all(&dispatch, &sink, &["one", "two", "three"]);
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 2);
    let answer = draining(&pipe);
    let probing = pipe.clone();
    bounded(
        &sink,
        "the barrier in the full queue of log-out",
        move || {
            while probing.shared().passed.load(Ordering::Relaxed) == 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
        },
    );
    // The two lines, and then the sink holds the warning.
    sink.allow(2);
    sink.entered();
    assert!(
        answer.recv_timeout(Duration::from_millis(300)).is_err(),
        "the drain answered before the warning was written: {:?}",
        sink.lines()
    );
    sink.set(true);
    assert_eq!(answer.recv_timeout(DEADLINE), Ok(Drained::Written));
    let found = warnings(&sink);
    assert_eq!(found.len(), 1, "{:?}", sink.lines());
    assert_eq!(found[0]["stdout_full"], 2);
}

/// A drain at a sink that never takes its write ends at its bound, and says so. Break: a wait for
/// the answer with no deadline, and the drain misses the deadline of the test.
#[test]
fn a_drain_at_a_held_sink_ends_at_its_bound() {
    let sink = Sink::shut();
    let pipe = queues(16, 1 << 20, &sink);
    put(&pipe, "held\n");
    sink.entered();
    let draining = pipe.clone();
    let began = Instant::now();
    let drained = bounded(&sink, "the drain", move || {
        draining.drain(Duration::from_millis(200))
    });
    assert_eq!(drained, Drained::TimedOut);
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "{:?}",
        began.elapsed()
    );
    sink.set(true);
}

/// A line larger than the bytes of the queue is refused at its first write, before any copy, and
/// counted apart. A line that grows past the bound in a second write is refused whole too. Nothing
/// of either reaches the sink. Break: no check of a line against the bound alone, and both count
/// as a full queue.
#[test]
fn a_line_larger_than_the_queue_is_refused() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(4, 4096, &sink);
    put(&pipe, &"x".repeat(5000));
    assert_eq!(pipe.shared().pipe.high.load(Ordering::Relaxed), 0);
    {
        let mut line = pipe.make_writer();
        line.write_all(&[b'y'; 3000]).unwrap();
        line.write_all(&[b'y'; 3000]).unwrap();
        line.write_all(b"\n").unwrap();
    }
    put(&pipe, "small\n");
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(lost(&pipe, Loss::TooLarge), 2);
    assert_eq!(lost(&pipe, Loss::QueueFull), 0);
    assert_eq!(sink.text(), "small\n");
    assert_eq!(pipe.shared().reserved(), 0);
}

/// A line that grows in a second write reserves its old buffer and its new one for the moment of
/// the move, and gives the old one back after: 1000 bytes, then 2000, reserve 3000 at the most.
/// The line reaches the sink whole. Break: a growth that reserves only the bytes it adds, and the
/// most reserved is 2000.
#[test]
fn a_growing_line_reserves_both_of_its_buffers() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(4, 4096, &sink);
    {
        let mut line = pipe.make_writer();
        line.write_all(&[b'a'; 1000]).unwrap();
        line.write_all(format!("{}\n", "a".repeat(999)).as_bytes())
            .unwrap();
    }
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(pipe.shared().pipe.high.load(Ordering::Relaxed), 3000);
    assert_eq!(sink.text(), format!("{}\n", "a".repeat(1999)));
    assert_eq!(pipe.shared().reserved(), 0);
}

/// A sink that takes a few bytes of each write gets every line whole: the thread writes the rest
/// itself, and keeps no buffer of it for later. Break: a short write taken as the whole one, and
/// the lines are cut.
#[test]
fn a_short_write_is_finished_by_the_thread() {
    let sink = Sink::new(true, Mode::Short);
    let pipe = queues(4, 4096, &sink);
    put(&pipe, "first line\n");
    put(&pipe, "second\n");
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(sink.text(), "first line\nsecond\n");
    assert_eq!(lost(&pipe, Loss::WriteFailed), 0);
}

/// The child of [`a_held_lock_of_stdout_holds_no_line`], in a process of its own. It holds the lock
/// of `std::io::Stdout`, as a print that waits or the flush at the exit holds it, and the queue of
/// `Pipe::start` must still write a line and drain.
#[cfg(unix)]
#[test]
#[ignore = "the child of a_held_lock_of_stdout_holds_no_line"]
fn the_child_that_holds_the_lock_of_stdout() {
    let held = io::stdout().lock();
    let pipe = Pipe::start().unwrap();
    put(&pipe, "written past the lock\n");
    let drained = pipe.drain(Duration::from_secs(2));
    drop(held);
    assert_eq!(drained, Drained::Written);
}

/// The queue of the server writes standard output through a descriptor of its own, and never through
/// `std::io::Stdout` (review R-SW-001). A child process holds the lock of `Stdout`, and its line still
/// reaches the pipe, with the drain `Written` within 2 seconds. Through `Stdout`, the thread of the log
/// waits for that lock, as a flush of the buffer of `Stdout` at the exit waits on a full pipe. Break:
/// `Output::of_stdout` that gives `Stdout`, and the drain of the child times out.
#[cfg(unix)]
#[test]
fn a_held_lock_of_stdout_holds_no_line() {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "logging::pipe::tests::the_child_that_holds_the_lock_of_stdout",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_remove("TADORU_TEST_FAIL_LOG_WRITER")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let reader = |stream: Option<Box<dyn io::Read + Send>>| {
        let (sent, read) = mpsc::channel();
        std::thread::spawn(move || {
            let mut all = String::new();
            if let Some(mut stream) = stream {
                let _ = stream.read_to_string(&mut all);
            }
            let _ = sent.send(all);
        });
        read
    };
    let printed = reader(
        child
            .stdout
            .take()
            .map(|out| Box::new(out) as Box<dyn io::Read + Send>),
    );
    let errors = reader(
        child
            .stderr
            .take()
            .map(|err| Box::new(err) as Box<dyn io::Read + Send>),
    );
    let until = Instant::now() + DEADLINE * 2;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > until {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let printed = printed.recv_timeout(DEADLINE).unwrap_or_default();
    let errors = errors.recv_timeout(DEADLINE).unwrap_or_default();
    assert!(
        status.is_some_and(|status| status.success()),
        "{status:?}\n{printed}\n{errors}"
    );
    assert!(printed.contains("written past the lock\n"), "{printed}");
}

/// A line keeps the form that was on when it was formatted, though the form changes while it
/// waits in the queue. Break: the text form for every event, and the second line is not JSON.
#[test]
fn a_queued_line_keeps_its_form() {
    let sink = Sink::shut();
    let pipe = queues(16, 1 << 20, &sink);
    let (dispatch, log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    log_all(&dispatch, &sink, &["as text"]);
    sink.entered();
    log.json_on.store(true, Ordering::Relaxed);
    log_all(&dispatch, &sink, &["as json"]);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let lines = sink.lines();
    let is_json = |line: &String| serde_json::from_str::<serde_json::Value>(line).is_ok();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains("as text") && !is_json(&lines[0]),
        "{lines:?}"
    );
    assert!(
        lines[1].contains("as json") && is_json(&lines[1]),
        "{lines:?}"
    );
}

/// A sink that refuses every write, as a pipe with no reader does, costs the lines and nothing
/// else: each is counted, the reservations go back, and a drain answers that the lines did not
/// reach it. Breaks: a failed write that is not counted; a drain that answers `Written`.
#[test]
fn a_refused_write_is_counted() {
    let sink = Sink::new(true, Mode::Broken);
    let pipe = queues(16, 1 << 20, &sink);
    put_all(&pipe, &sink, vec!["a\n".into(), "b\n".into(), "c\n".into()]);
    let draining = pipe.clone();
    let drained = bounded(&sink, "the drain", move || draining.drain(DEADLINE));
    assert_eq!(drained, Drained::Failed);
    assert_eq!(lost(&pipe, Loss::WriteFailed), 3);
    assert_eq!(pipe.shared().reserved(), 0);
    assert_eq!(sink.text(), "");
}

/// A warning that the sink refuses fails the drain, and is no lost line: the count of the loss
/// waits for the next warning. Break: a drain that answers `Written` whatever was written.
#[test]
fn a_refused_warning_fails_the_drain() {
    let sink = Sink::new(false, Mode::RefusesWarning);
    let pipe = outlet(4, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Json);
    log_all(&dispatch, &sink, &["zero"]);
    sink.entered();
    log_all(
        &dispatch,
        &sink,
        &["a", "b", "c", "d", "e", "f", "g", "h", "i"],
    );
    handed(&pipe, &sink);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Failed);
    assert!(warnings(&sink).is_empty(), "{:?}", sink.lines());
    assert_eq!(waiting(&pipe, Loss::StdoutFull), 5);
    assert_eq!(lost(&pipe, Loss::WriteFailed), 0);
    assert_eq!(sink.lines().len(), 5, "{:?}", sink.lines());
}

/// A flush that fails fails the drain, though every line was written. Control: the same lines into
/// a sink whose flush works give `Written`. Break: the result of the flush thrown away.
#[test]
fn a_failed_flush_fails_the_drain() {
    for (mode, drained) in [
        (Mode::FlushFails, Drained::Failed),
        (Mode::Fine, Drained::Written),
    ] {
        let sink = Sink::new(true, mode);
        let pipe = queues(16, 1 << 20, &sink);
        put(&pipe, "a\n");
        assert_eq!(pipe.drain(DEADLINE), drained);
        assert_eq!(sink.text(), "a\n");
    }
}

/// A drain says each failure once. A write and a flush that both fail give `Failed`, and the next
/// drain, after a write that goes through, says `Written`. Break: a failed flush that leaves the
/// failure of the write for the next drain.
#[test]
fn a_failure_is_said_at_one_drain() {
    let sink = Sink::new(true, Mode::Down);
    let pipe = queues(16, 1 << 20, &sink);
    put(&pipe, "lost\n");
    assert_eq!(pipe.drain(DEADLINE), Drained::Failed);
    sink.turn(Mode::Fine);
    put(&pipe, "kept\n");
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(sink.text(), "kept\n");
}

/// A write that stops part way leaves one broken line, and the next line starts on a line of its
/// own, and the drain says that a line failed. Break: no newline after a cut, and the next line
/// runs on from the broken one.
#[test]
fn a_cut_write_leaves_the_next_line_whole() {
    let sink = Sink::new(true, Mode::Cut);
    let pipe = queues(16, 1 << 20, &sink);
    put(&pipe, "first\n");
    put(&pipe, "second\n");
    assert_eq!(pipe.drain(DEADLINE), Drained::Failed);
    assert_eq!(sink.text(), "fir\nsecond\n");
    assert_eq!(lost(&pipe, Loss::WriteFailed), 1);
}

/// A thread `log-out` that panics holds nobody, and loses no line without a count: the line in its
/// hands and the 2 lines in its queue count as lost to a gone writer, their bytes go back, a drain
/// ends within its bound, and a later line counts too, while the pipe still takes it. Break: a line
/// that drops unwritten without a count, and the 3 lines are never counted.
#[test]
fn a_panic_of_the_writer_holds_nobody() {
    let sink = Sink::new(false, Mode::Panics);
    let pipe = queues(16, 1 << 20, &sink);
    put(&pipe, "boom\n");
    sink.entered();
    put(&pipe, "b\n");
    put(&pipe, "c\n");
    sink.set(true);
    let probing = pipe.clone();
    bounded(
        &sink,
        "the count and the release of the lost lines",
        move || {
            while lost(&probing, Loss::WriterGone) < 3 || probing.shared().reserved() > 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
        },
    );
    assert_eq!(lost(&pipe, Loss::WriterGone), 3);
    assert_eq!(pipe.shared().reserved(), 0);
    put(&pipe, "after\n");
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::WriterGone), 4);
    assert_eq!(lost(&pipe, Loss::QueueFull), 0);
    let draining = pipe.clone();
    let drained = bounded(&sink, "the drain", move || draining.drain(DEADLINE));
    assert_eq!(drained, Drained::WriterGone);
}

/// 4 producers put numbered lines while a seeded schedule holds and opens the sink. The lines of
/// one producer keep their order, and each line is written or counted as lost, once. Break: a
/// line that is lost and not counted, or counted twice.
#[test]
fn lines_keep_their_order_and_their_count() {
    for seed in [1_u64, 7, 42, 1009, 65_537] {
        let sink = Sink::shut();
        let pipe = queues(8, 2048, &sink);
        let handles: Vec<_> = (0..4)
            .map(|producer| {
                let pipe = pipe.clone();
                std::thread::spawn(move || {
                    for i in 0..300 {
                        put(&pipe, &format!("{producer} {i}\n"));
                    }
                })
            })
            .collect();
        let schedule = sink.clone();
        let turning = std::thread::spawn(move || {
            let mut draws = Draws(seed);
            for step in 0..40 {
                schedule.set(step % 2 == 1);
                std::thread::sleep(Duration::from_micros(draws.next(2000)));
            }
            schedule.set(true);
        });
        bounded(&sink, "the producers", move || {
            handles
                .into_iter()
                .for_each(|handle| handle.join().unwrap());
            turning.join().unwrap();
        });
        assert_eq!(pipe.drain(DEADLINE), Drained::Written);
        let mut last = [None::<u32>; 4];
        let lines = sink.lines();
        for line in &lines {
            let (producer, i) = line.split_once(' ').unwrap();
            let producer: usize = producer.parse().unwrap();
            let i: u32 = i.parse().unwrap();
            assert!(
                last[producer] < Some(i),
                "seed {seed}: {line} after {:?}",
                last[producer]
            );
            last[producer] = Some(i);
        }
        assert_eq!(lines.len() + lost_in_all(&pipe), 1200, "seed {seed}");
    }
}

/// A print goes to the sink as it is, with no level, time or field, and a full queue of `log-out`
/// drops it whole, as it drops a line, as `stdout_full`. Break: a print through the log, and it
/// gets a level and a time.
#[test]
fn a_print_is_written_as_it_is() {
    let sink = Sink::shut();
    let pipe = outlet(1, 1 << 20, &sink);
    let (_dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    let text = "setup token: abc\nIt works once.\n";
    pipe.print(text);
    sink.entered();
    put(&pipe, "queued\n");
    let printing = pipe.clone();
    bounded(&sink, "a print", move || printing.print("dropped\n"));
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 1);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let written = sink.text();
    assert!(written.starts_with(&format!("{text}queued\n")), "{written}");
    assert!(!written.contains("dropped\n"), "{written}");
}

/// The counter of the losses reads the count since the start, for each reason, and a second
/// publication sets the same value rather than adding it again. A reason with no loss reads 0, so
/// that its first loss is a rise. Breaks: `increment` in place of `absolute`, and the second
/// publication doubles it; no series for a reason with no loss, such as `stdout_full`.
#[test]
fn the_counter_of_losses_holds_the_count_since_the_start() {
    let sink = Sink::shut();
    let pipe = Pipe::with_bounds(
        Bounds {
            lines: 64,
            bytes: 4096,
        },
        Bounds {
            lines: 2,
            bytes: 4096,
        },
        sink.clone(),
    )
    .unwrap();
    put(&pipe, "0\n");
    sink.entered();
    put_all(&pipe, &sink, (1..6).map(|i| format!("{i}\n")).collect());
    put(&pipe, &"x".repeat(5000));
    handed(&pipe, &sink);
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        pipe.publish();
        pipe.publish();
    });
    sink.set(true);
    let text = handle.render();
    for (reason, count) in [
        ("stdout_full", 3),
        ("queue_full", 0),
        ("too_large", 1),
        ("write_failed", 0),
        ("writer_gone", 0),
        ("ring_busy", 0),
        ("file_full", 0),
        ("file_write_failed", 0),
        ("file_queue_full", 0),
    ] {
        assert!(
            text.contains(&format!(
                "dns_log_dropped_total{{reason=\"{reason}\"}} {count}\n"
            )),
            "{text}"
        );
    }
}

/// Log `message` at `level` through `dispatch`, to the target `elsewhere`, on a thread of its own.
fn log_at(dispatch: &Dispatch, sink: &Sink, level: tracing::Level) {
    let dispatch = dispatch.clone();
    bounded(sink, "a producer", move || {
        tracing::dispatcher::with_default(&dispatch, || match level {
            tracing::Level::ERROR => tracing::error!(target: "tadoru::test", count = 3, "an event"),
            tracing::Level::WARN => tracing::warn!(target: "tadoru::test", count = 3, "an event"),
            _ => tracing::info!(target: "tadoru::test", count = 3, "an event"),
        });
    });
}

fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    u64::try_from(since.as_millis()).unwrap()
}

/// The setup token goes to the sink as plain text: the thread of the log takes it as `Plain`, never
/// as an `Event`, and the event after it keeps its metadata. Break: `print` through
/// `make_writer_for`, and the token is an event with a level.
#[test]
fn the_setup_token_is_plain_text_and_no_event() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(16, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    pipe.print("setup token: abc\n");
    log_at(&dispatch, &sink, tracing::Level::INFO);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert!(
        sink.text().starts_with("setup token: abc\n"),
        "{}",
        sink.text()
    );
    let seen = pipe.shared().seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0], Seen::Plain);
    assert!(matches!(seen[1], Seen::Event(_)), "{seen:?}");
    assert_eq!(pipe.shared().reserved(), 0);
}

/// An event reaches the thread with its level, its target and a time between the moment before
/// the call and the moment after, in the text form and in the JSON form. Breaks: a level taken
/// from the wrong event; a time of 0; a target that is not the one of the event.
#[test]
fn an_event_carries_its_level_its_target_and_its_time() {
    for format in [LogFormat::Text, LogFormat::Json] {
        let sink = Sink::new(true, Mode::Fine);
        let pipe = queues(16, 1 << 20, &sink);
        let (dispatch, _log) = logged(&pipe, LogLevel::Info, format);
        let before = now_ms();
        log_at(&dispatch, &sink, tracing::Level::WARN);
        log_at(&dispatch, &sink, tracing::Level::ERROR);
        let after = now_ms();
        assert_eq!(pipe.drain(DEADLINE), Drained::Written);
        let seen = pipe.shared().seen.lock().unwrap().clone();
        let levels = [tracing::Level::WARN, tracing::Level::ERROR];
        assert_eq!(seen.len(), 2, "{seen:?}");
        for (one, level) in seen.iter().zip(levels) {
            let Seen::Event(meta) = one else {
                panic!("not an event: {one:?}");
            };
            assert_eq!(meta.level, level, "{format:?}");
            assert_eq!(&*meta.target, "tadoru::test");
            assert!(
                (before..=after).contains(&meta.time),
                "{} {before} {after}",
                meta.time
            );
        }
        let written = sink.text();
        assert!(
            written.contains("an event") && written.contains("tadoru::test"),
            "{written}"
        );
        assert_eq!(pipe.shared().reserved(), 0);
    }
}

/// A target past the limit is cut at a character boundary, and its bytes are reserved with the
/// line and given back with it. Breaks: no cut, and the target is 140 bytes; no reservation, and
/// the high mark is the line alone.
#[test]
fn a_long_target_is_cut_and_reserved() {
    const LONG: &str = concat!(
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
    );
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(16, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Json);
    bounded(&sink, "a producer", {
        let dispatch = dispatch.clone();
        move || {
            tracing::dispatcher::with_default(&dispatch, || {
                tracing::info!(target: LONG, "long");
            });
        }
    });
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let seen = pipe.shared().seen.lock().unwrap().clone();
    let Some(Seen::Event(meta)) = seen.first() else {
        panic!("{seen:?}");
    };
    assert_eq!(meta.target.len(), TARGET);
    let line = sink.text().len();
    assert!(pipe.shared().pipe.high.load(Ordering::Relaxed) >= TARGET + line);
    assert_eq!(pipe.shared().reserved(), 0);
}

/// A target that does not fit in the bytes of the queue loses the line, counted, and reserves
/// nothing. Break: the refusal returns no loss, and the count is 0.
#[test]
fn a_target_the_queue_cannot_hold_loses_the_line() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(16, 4, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    log_at(&dispatch, &sink, tracing::Level::INFO);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(lost(&pipe, Loss::TooLarge), 1);
    assert!(pipe.shared().seen.lock().unwrap().is_empty());
    assert_eq!(pipe.shared().reserved(), 0);
}

/// No line holds a colour code, at any level, with a field and inside a span. Break: the text form
/// with colours, which the formatter turns on by default.
#[test]
fn no_line_holds_a_colour_code() {
    for format in [LogFormat::Text, LogFormat::Json] {
        let sink = Sink::new(true, Mode::Fine);
        let pipe = queues(64, 1 << 20, &sink);
        let (dispatch, _log) = logged(&pipe, LogLevel::Trace, format);
        let inner = dispatch.clone();
        bounded(&sink, "a producer", move || {
            tracing::dispatcher::with_default(&inner, || {
                let span = tracing::info_span!("query", client = "\u{1b}[31mred");
                let _entered = span.enter();
                tracing::error!(count = 1, note = "\u{1b}[31mred", "error");
                tracing::warn!("warn");
                tracing::info!("info");
                tracing::debug!("debug");
                tracing::trace!("trace");
            });
        });
        assert_eq!(pipe.drain(DEADLINE), Drained::Written);
        let written = sink.text();
        assert_eq!(written.lines().count(), 5, "{written}");
        assert!(!written.contains('\u{1b}'), "{written:?}");
    }
}

/// A target of 127 bytes and a two-byte character is cut before the character, and the cut target
/// is whole text. Break: a cut at the byte 128, which is inside the character, and the slice
/// fails or the target holds a broken character.
#[test]
fn a_target_is_cut_before_a_multibyte_character() {
    const WIDE: &str = concat!(
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxxxxx",
        "xxxxxxx",
        "\u{e9}",
    );
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(16, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    bounded(&sink, "a producer", move || {
        tracing::dispatcher::with_default(&dispatch, || tracing::info!(target: WIDE, "wide"));
    });
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    let seen = pipe.shared().seen.lock().unwrap().clone();
    let Some(Seen::Event(meta)) = seen.first() else {
        panic!("{seen:?}");
    };
    assert_eq!(&*meta.target, &WIDE[..127]);
    assert_eq!(pipe.shared().reserved(), 0);
}

/// A record of the `log` crate carries its own target and level to the pipe, not the target `log`
/// of the bridge, in both forms; the next event of `tracing` has its own target again. Breaks: no
/// hand-over, and the target is `log`; a target that is not cleared, and the next event keeps it.
#[test]
fn a_record_of_the_log_crate_keeps_its_target() {
    for format in [LogFormat::Text, LogFormat::Json] {
        let sink = Sink::new(true, Mode::Fine);
        let pipe = queues(16, 1 << 20, &sink);
        let (dispatch, _log) = logged(&pipe, LogLevel::Info, format);
        bounded(&sink, "a producer", move || {
            tracing::dispatcher::with_default(&dispatch, || {
                let record = log::Record::builder()
                    .target("rustls::client::hs")
                    .level(log::Level::Warn)
                    .args(format_args!("a record"))
                    .build();
                tracing_log::format_trace(&record).unwrap();
                tracing::info!(target: "tadoru::test", "after");
            });
        });
        assert_eq!(pipe.drain(DEADLINE), Drained::Written);
        let seen = pipe.shared().seen.lock().unwrap().clone();
        let [Seen::Event(first), Seen::Event(second)] = &seen[..] else {
            panic!("{format:?} {seen:?}");
        };
        assert_eq!(&*first.target, "rustls::client::hs", "{format:?}");
        assert_eq!(first.level, tracing::Level::WARN);
        assert_eq!(&*second.target, "tadoru::test", "{format:?}");
        assert_eq!(pipe.shared().reserved(), 0);
    }
}

/// A standard output that stops reading holds neither the thread `log` nor the pipe. With
/// `log-out` held in a write and its queue of 4 full, each of 200 lines through a pipe of 4 lines
/// is still taken by `log`, which gives back its reservation in the pipe, and the 196 lines that
/// do not fit are lost as `stdout_full`, none as `queue_full`. Once standard output reads again,
/// the lines that fit reach it. Breaks: a hand-over that waits for room in the queue of `log-out`,
/// and the pipe keeps its reservation past the deadline; the reservation of the pipe kept until
/// the write, the same.
#[test]
fn a_stalled_standard_output_holds_neither_log_nor_the_pipe() {
    let sink = Sink::shut();
    let pipe = queues(4, 1 << 20, &sink);
    put(&pipe, "0\n");
    sink.entered();
    let putting = pipe.clone();
    bounded(&sink, "the thread log", move || {
        for i in 1..=200 {
            put(&putting, &format!("{i}\n"));
            while putting.shared().pipe.reserved() > 0 {
                std::thread::yield_now();
            }
        }
    });
    assert_eq!(lost(&pipe, Loss::StdoutFull), 196);
    assert_eq!(lost(&pipe, Loss::QueueFull), 0);
    assert_eq!(waiting(&pipe, Loss::StdoutFull), 196);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(
        sink.lines()
            .into_iter()
            .filter(|line| !line.contains(WARNING))
            .collect::<Vec<_>>(),
        ["0", "1", "2", "3", "4"]
    );
    assert_eq!(pipe.shared().reserved(), 0);
}

/// How the standard output of [`each_budget_keeps_its_bound`] fails.
#[derive(Clone, Copy, Debug)]
enum Stall {
    /// It takes no write until the producers are done.
    Held,
    /// It panics at its first write, so `log-out` is gone.
    Panics,
}

/// 8 threads put lines of random size near the bounds while standard output is held, and while
/// `log-out` has ended in a panic, through a pipe of 16 KiB to a queue of `log-out` of 4 KiB. At no moment does the pipe or the queue of `log-out` reserve
/// more than its bound, each line is written or counted as lost, once, and every reservation goes
/// back after. A held standard output fills its queue, and costs `stdout_full`. A gone `log-out`
/// costs `writer_gone`, and the pipe still takes the lines. Before `log-out` reaches its first
/// write and panics, its queue can fill, so that case can cost `stdout_full` too. Breaks: the queue of `log-out` that
/// takes a line with no check of its bytes, and its high mark passes the bound; a line of the queue
/// of `log-out` that drops with no release, and the reservation stays.
#[test]
fn each_budget_keeps_its_bound() {
    for stall in [Stall::Held, Stall::Panics] {
        for round in 0..5_u64 {
            let sink = match stall {
                Stall::Held => Sink::shut(),
                Stall::Panics => Sink::new(true, Mode::Panics),
            };
            // The pipe holds more than the queue of `log-out`, so the lines that reach `log` fill
            // that queue, whether `log` keeps up with the producers or not.
            let pipe = Pipe::with_bounds(
                Bounds {
                    lines: 64,
                    bytes: 16_384,
                },
                Bounds {
                    lines: 8,
                    bytes: 4096,
                },
                sink.clone(),
            )
            .unwrap();
            let producers: Vec<_> = (0..8_u64)
                .map(|thread| {
                    let mut draws = Draws(round * 31 + thread + 1);
                    (0..100)
                        .map(|i| {
                            let size = usize::try_from(100 + draws.next(1400)).unwrap();
                            format!("{thread}-{i} {}\n", "x".repeat(size))
                        })
                        .collect::<Vec<_>>()
                })
                .collect();
            let sent: usize = producers.iter().map(Vec::len).sum();
            let handles: Vec<_> = producers
                .into_iter()
                .map(|texts| {
                    let pipe = pipe.clone();
                    std::thread::spawn(move || texts.iter().for_each(|text| put(&pipe, text)))
                })
                .collect();
            bounded(&sink, "the producers", move || {
                handles
                    .into_iter()
                    .for_each(|handle| handle.join().unwrap());
            });
            handed(&pipe, &sink);
            match stall {
                Stall::Held => {
                    assert!(lost(&pipe, Loss::StdoutFull) > 0, "{stall:?} {round}");
                    sink.set(true);
                    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
                }
                Stall::Panics => {
                    let draining = pipe.clone();
                    let drained = bounded(&sink, "the drain", move || draining.drain(DEADLINE));
                    assert_eq!(drained, Drained::WriterGone);
                }
            }
            for (name, budget, bound) in [
                ("pipe", &pipe.shared().pipe, 16_384),
                ("out", &pipe.shared().out, 4096),
            ] {
                let high = budget.high.load(Ordering::Relaxed);
                assert!(
                    high > 0 && high <= bound,
                    "{stall:?} {round}: {high} bytes of {name} reserved at once"
                );
            }
            let probing = pipe.clone();
            bounded(&sink, "the release of every reservation", move || {
                while probing.shared().reserved() > 0 {
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
            let written = sink.lines().len();
            assert_eq!(written + lost_in_all(&pipe), sent, "{stall:?} {round}");
            assert_eq!(pipe.shared().live(), 0, "{stall:?} {round}");
            assert_eq!(pipe.shared().uncovered.load(Ordering::Relaxed), 0);
            if let Stall::Panics = stall {
                assert_eq!(written, 0);
                assert!(lost(&pipe, Loss::WriterGone) > 0);
            }
        }
    }
}

/// The setup token passes the thread `log` to standard output byte for byte, between the events
/// before and after it, and `log` takes it as plain text. Where the queue of `log-out` is full, the
/// token is lost there and counted once, as `stdout_full`, with no other count. Breaks: a
/// distributor that hands on events alone, and the token never reaches standard output; a token
/// counted for a second sink, and the count is 2.
#[test]
fn the_setup_token_goes_to_standard_output_alone() {
    let sink = Sink::shut();
    let pipe = outlet(1, 1 << 20, &sink);
    let (dispatch, _log) = logged(&pipe, LogLevel::Info, LogFormat::Text);
    log_at(&dispatch, &sink, tracing::Level::INFO);
    sink.entered();
    pipe.print("setup token: abc\n");
    let printing = pipe.clone();
    bounded(&sink, "a print", move || {
        printing.print("setup token: lost\n")
    });
    handed(&pipe, &sink);
    assert_eq!(lost_in_all(&pipe), 1);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 1);
    sink.set(true);
    // The queue of one line has room again once the token is written.
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    log_at(&dispatch, &sink, tracing::Level::WARN);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(lost_in_all(&pipe), 1);
    let lines = sink.lines();
    let lines: Vec<_> = lines
        .iter()
        .filter(|line| !line.contains(WARNING))
        .collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0].contains("an event"), "{lines:?}");
    assert_eq!(lines[1], "setup token: abc");
    assert!(lines[2].contains("an event"), "{lines:?}");
    let seen = pipe.shared().seen.lock().unwrap().clone();
    assert!(
        matches!(
            &seen[..],
            [Seen::Event(_), Seen::Plain, Seen::Plain, Seen::Event(_)]
        ),
        "{seen:?}"
    );
    assert_eq!(pipe.shared().reserved(), 0);
}

/// A holder frees its buffer before its bytes go back, after a write and at a refusal. The disposal
/// of one line is held right after its release, and the buffers that are alive then fit in what the
/// two budgets hold: after the write, no buffer is alive and the queue of `log-out` holds nothing;
/// at a refusal by the full queue of `log-out`, and at one by its bytes, the two lines that
/// `log-out` holds are alive and reserved, and the refused line is gone; at a write that panics,
/// no buffer is alive. Breaks: the claim of `log-out` that gives back its bytes before its handle
/// of the line drops; a line refused by the bytes whose buffer outlives the release of the pipe; a
/// `write_line` that holds the line and the claim apart, so the unwind drops the claim first.
#[test]
fn a_buffer_is_freed_before_its_bytes_go_back() {
    let long = format!("{}\n", "x".repeat(999));

    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(16, 1 << 20, &sink);
    pipe.shared().pause.arm(Side::Out, long.len());
    put(&pipe, &long);
    let pausing = pipe.clone();
    assert!(
        bounded(&sink, "the held write", move || pausing
            .shared()
            .pause
            .held()),
        "no release was held"
    );
    assert_eq!(pipe.shared().live(), 0, "a written line outlives its bytes");
    // The thread `log` can still hold the line in the pipe for a moment, after `log-out` wrote it.
    assert_eq!(pipe.shared().out.reserved(), 0);
    pipe.shared().pause.resume();
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);

    let sink = Sink::shut();
    let pipe = outlet(1, 1 << 20, &sink);
    put(&pipe, "0\n");
    sink.entered();
    put(&pipe, "1\n");
    handed(&pipe, &sink);
    pipe.shared().pause.arm(Side::Pipe, long.len());
    let putting = pipe.clone();
    let line = long.clone();
    bounded(&sink, "a producer", move || put(&putting, &line));
    let pausing = pipe.clone();
    assert!(
        bounded(&sink, "the held refusal", move || pausing
            .shared()
            .pause
            .held()),
        "no release was held"
    );
    let (live, reserved) = (pipe.shared().live(), pipe.shared().reserved());
    assert_eq!(
        (live, reserved),
        (4, 4),
        "a refused line outlives its bytes"
    );
    pipe.shared().pause.resume();
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 1);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(pipe.shared().live(), 0);

    // The same refusal by the bytes of the queue of `log-out`, which has a slot for the line but
    // no room for its bytes.
    let sink = Sink::shut();
    let pipe = Pipe::with_bounds(
        Bounds {
            lines: LINES,
            bytes: BYTES,
        },
        Bounds {
            lines: 16,
            bytes: long.len(),
        },
        sink.clone(),
    )
    .unwrap();
    put(&pipe, "0\n");
    sink.entered();
    put(&pipe, "1\n");
    handed(&pipe, &sink);
    pipe.shared().pause.arm(Side::Pipe, long.len());
    let putting = pipe.clone();
    let line = long.clone();
    bounded(&sink, "a producer", move || put(&putting, &line));
    let pausing = pipe.clone();
    assert!(
        bounded(&sink, "the held refusal", move || pausing
            .shared()
            .pause
            .held()),
        "no release was held"
    );
    let (live, reserved) = (pipe.shared().live(), pipe.shared().reserved());
    assert_eq!(
        (live, reserved),
        (4, 4),
        "a line refused by the bytes outlives them"
    );
    pipe.shared().pause.resume();
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 1);
    assert_eq!(pipe.shared().out.full_bytes.load(Ordering::Relaxed), 1);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(pipe.shared().live(), 0);

    // A write that panics: the unwind of `log-out` frees the buffer of the line before its claim
    // gives back the bytes (review LS-C2-001).
    let sink = Sink::new(true, Mode::Panics);
    let pipe = queues(16, 1 << 20, &sink);
    pipe.shared().pause.arm(Side::Out, long.len());
    put(&pipe, &long);
    let pausing = pipe.clone();
    assert!(
        bounded(&sink, "the held unwind", move || pausing
            .shared()
            .pause
            .held()),
        "no release was held"
    );
    assert_eq!(
        pipe.shared().live(),
        0,
        "a line whose write panicked outlives its bytes"
    );
    pipe.shared().pause.resume();
}

/// A line stays inside the two budgets through its hand-over: before the queue of `log-out`
/// reserves it, the pipe still does. One line at a time, so no other line holds bytes then.
/// Break: the reservation of the pipe given back before the queue of `log-out` reserves the line.
#[test]
fn a_line_stays_reserved_through_its_hand_over() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(16, 1 << 20, &sink);
    for i in 0..5 {
        put(&pipe, &format!("line {i}\n"));
        assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    }
    assert_eq!(sink.lines().len(), 5);
    assert_eq!(pipe.shared().uncovered.load(Ordering::Relaxed), 0);
}

/// The barriers alive now.
fn barriers(pipe: &Pipe) -> usize {
    pipe.shared().control.load(Ordering::SeqCst)
}

/// A stop at full queues (ADR-339 point 3). The pipe, full of lines that `log` does not take yet,
/// takes the barrier in a slot of its own, and refuses the next line all the same. Once `log` runs,
/// the drain answers with the lines before it written. Then the queue of `log-out`, full of lines
/// at a held standard output, takes a barrier too, and its drain answers once standard output
/// takes the lines, well before its deadline. Each slot goes back. Breaks: a pipe with no slot for
/// a barrier, and the barrier never enters the full pipe; the same for the queue of `log-out`,
/// and the barrier never passes.
#[test]
fn a_stop_with_full_queues_passes_each_barrier() {
    let sink = Sink::new(true, Mode::Fine);
    let lines = Bounds {
        lines: 4,
        bytes: 1 << 20,
    };
    let (pipe, receiver, ring) = Pipe::unstarted(lines, lines);
    put_all(&pipe, &sink, (0..4).map(|i| format!("{i}\n")).collect());
    let answer = draining(&pipe);
    until(&pipe, &sink, "the barrier in the full pipe", |shared| {
        shared.entered.load(Ordering::Relaxed) == 1
    });
    put(&pipe, "refused\n");
    assert_eq!(lost(&pipe, Loss::QueueFull), 1);
    pipe.spawn(receiver, ring, sink.clone()).unwrap();
    assert_eq!(answer.recv_timeout(DEADLINE), Ok(Drained::Written));
    assert_eq!(sink.text(), "0\n1\n2\n3\n");

    let sink = Sink::shut();
    let pipe = outlet(2, 1 << 20, &sink);
    put(&pipe, "0\n");
    sink.entered();
    put_all(&pipe, &sink, (1..6).map(|i| format!("{i}\n")).collect());
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 3);
    let began = Instant::now();
    let answer = draining(&pipe);
    until(
        &pipe,
        &sink,
        "the barrier in the full queue of log-out",
        |shared| shared.passed.load(Ordering::Relaxed) == 1,
    );
    sink.set(true);
    assert_eq!(answer.recv_timeout(DEADLINE), Ok(Drained::Written));
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(sink.text(), "0\n1\n2\n");
    until(&pipe, &sink, "the slots back", |shared| {
        shared.control.load(Ordering::SeqCst) == 0
    });
}

/// A stop at a standard output that never takes its write, with both queues full: the drain says
/// `TimedOut` at its deadline, not before it and not long after, and joins no thread, so
/// `log-out` stays in its write. The pipe still takes a line meanwhile. Once standard output reads
/// again, the late barrier gives its slot back. Break: a wait for the answer with no deadline, and
/// the drain misses the deadline of the test.
#[test]
fn a_stop_at_a_held_standard_output_ends_at_its_deadline() {
    let sink = Sink::shut();
    let pipe = outlet(2, 1 << 20, &sink);
    put(&pipe, "held\n");
    sink.entered();
    put_all(&pipe, &sink, (0..4).map(|i| format!("{i}\n")).collect());
    handed(&pipe, &sink);
    let draining = pipe.clone();
    let began = Instant::now();
    let drained = bounded(&sink, "the drain", move || {
        draining.drain(Duration::from_millis(300))
    });
    let took = began.elapsed();
    assert_eq!(drained, Drained::TimedOut);
    assert!(
        took >= Duration::from_millis(300) && took < Duration::from_secs(1),
        "{took:?}"
    );
    assert_eq!(sink.text(), "", "log-out left its write");
    assert_eq!(barriers(&pipe), 1, "the barrier is still in the queue");
    put(&pipe, "after\n");
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 3);
    sink.set(true);
    until(&pipe, &sink, "the slot back", |shared| {
        shared.control.load(Ordering::SeqCst) == 0
    });
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
}

/// A second signal drains again with half a second while the drain of the stop still waits at a
/// held standard output. Both barriers are in, the second drain ends at its own deadline whatever
/// the first one waits for, and the first answers once standard output reads. Break: one slot for
/// barriers, and the second barrier never enters.
#[test]
fn a_second_drain_ends_at_its_own_deadline() {
    let sink = Sink::shut();
    let pipe = queues(16, 1 << 20, &sink);
    put(&pipe, "held\n");
    sink.entered();
    let first = draining(&pipe);
    until(&pipe, &sink, "the first barrier", |shared| {
        shared.entered.load(Ordering::Relaxed) == 1
    });
    let began = Instant::now();
    let second = draining_for(&pipe, DRAIN_AGAIN);
    until(&pipe, &sink, "the second barrier", |shared| {
        shared.entered.load(Ordering::Relaxed) == 2
    });
    assert_eq!(second.recv_timeout(DEADLINE), Ok(Drained::TimedOut));
    let took = began.elapsed();
    assert!(
        took >= DRAIN_AGAIN && took < DRAIN_AGAIN + Duration::from_millis(700),
        "{took:?}"
    );
    assert!(first.try_recv().is_err(), "the first drain ended too");
    sink.set(true);
    assert_eq!(first.recv_timeout(DEADLINE), Ok(Drained::Written));
    assert_eq!(sink.text(), "held\n");
}

/// The slots of the barriers are few: with each of them held at a held standard output, one more
/// drain waits for a slot until its deadline, and the pipe still takes lines. Once standard output
/// reads, each held drain answers and each slot goes back. Break: no bound on the barriers, and a
/// fifth enters the queue.
#[test]
fn the_slots_of_the_barriers_are_bounded() {
    let sink = Sink::shut();
    let pipe = queues(16, 1 << 20, &sink);
    put(&pipe, "held\n");
    sink.entered();
    let held: Vec<_> = (0..CONTROL).map(|_| draining(&pipe)).collect();
    until(&pipe, &sink, "every slot taken", |shared| {
        shared.entered.load(Ordering::Relaxed) == CONTROL
    });
    let draining = pipe.clone();
    let began = Instant::now();
    let drained = bounded(&sink, "the drain with no slot", move || {
        draining.drain(Duration::from_millis(200))
    });
    assert_eq!(drained, Drained::TimedOut);
    assert!(began.elapsed() < Duration::from_secs(1));
    assert_eq!(pipe.shared().entered.load(Ordering::Relaxed), CONTROL);
    put(&pipe, "more\n");
    sink.set(true);
    for answer in held {
        assert_eq!(answer.recv_timeout(DEADLINE), Ok(Drained::Written));
    }
    until(&pipe, &sink, "the slots back", |shared| {
        shared.control.load(Ordering::SeqCst) == 0
    });
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(sink.text(), "held\nmore\n");
}

/// A thread `log` that panics with a barrier in the pipe: the drain hears at once that the writer
/// is gone, and does not wait for its deadline. The lines in the pipe count as `writer_gone`, every
/// reservation and every slot goes back, and each later drain, more than there are slots, says
/// the same at once. Break: a drain that waits on where the barrier dropped with no answer, and it
/// says `TimedOut` at its deadline.
#[test]
fn a_dead_distributor_is_not_waited_for() {
    let sink = Sink::new(true, Mode::Fine);
    let lines = Bounds {
        lines: 16,
        bytes: 1 << 20,
    };
    let (pipe, receiver, ring) = Pipe::unstarted(lines, lines);
    put(&pipe, "a\n");
    put(&pipe, "b\n");
    let answer = draining_for(&pipe, Duration::from_secs(3));
    until(&pipe, &sink, "the barrier in the pipe", |shared| {
        shared.entered.load(Ordering::Relaxed) == 1
    });
    pipe.shared().crash.store(true, Ordering::Relaxed);
    let began = Instant::now();
    pipe.spawn(receiver, ring, sink.clone()).unwrap();
    assert_eq!(answer.recv_timeout(DEADLINE), Ok(Drained::WriterGone));
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    until(&pipe, &sink, "the release of the pipe", |shared| {
        shared.reserved() == 0 && shared.control.load(Ordering::SeqCst) == 0
    });
    assert_eq!(lost(&pipe, Loss::WriterGone), 2);
    put(&pipe, "after\n");
    assert_eq!(lost(&pipe, Loss::WriterGone), 3);
    for _ in 0..=CONTROL {
        let draining = pipe.clone();
        let drained = bounded(&sink, "a later drain", move || {
            draining.drain(Duration::from_secs(3))
        });
        assert_eq!(drained, Drained::WriterGone);
    }
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(sink.text(), "");
}

/// A thread `log-out` that panics with a barrier in its queue: the drain hears at once that the
/// writer is gone, not at its deadline, and the slot goes back. A later drain, which `log` cannot
/// pass to `log-out`, says the same at once. Break: a drain that waits on where the barrier dropped
/// with no answer, and it says `TimedOut` at its deadline.
#[test]
fn a_dead_sink_is_not_waited_for() {
    let sink = Sink::new(false, Mode::Panics);
    let pipe = queues(16, 1 << 20, &sink);
    put(&pipe, "boom\n");
    sink.entered();
    put(&pipe, "b\n");
    let answer = draining_for(&pipe, Duration::from_secs(3));
    until(
        &pipe,
        &sink,
        "the barrier in the queue of log-out",
        |shared| shared.passed.load(Ordering::Relaxed) == 1,
    );
    let began = Instant::now();
    sink.set(true);
    assert_eq!(answer.recv_timeout(DEADLINE), Ok(Drained::WriterGone));
    until(&pipe, &sink, "the slot back", |shared| {
        shared.control.load(Ordering::SeqCst) == 0
    });
    let draining = pipe.clone();
    let drained = bounded(&sink, "a later drain", move || {
        draining.drain(Duration::from_secs(3))
    });
    assert_eq!(drained, Drained::WriterGone);
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(barriers(&pipe), 0);
}

/// The lines that the queue `side` counts now.
fn queued(pipe: &Pipe, side: Side) -> usize {
    pipe.shared().budget(side).queued.load(Ordering::SeqCst)
}

/// A thread `log-out` that panics with its queue full leaves no count of a line in that queue: the
/// line in its write and the 2 lines that the channel throws away count as `writer_gone`, the queue
/// counts 0 lines, and a later line is lost as `writer_gone` too, not as `stdout_full` (review
/// LS-C-001). Break: a permit that drops in an unwind keeps its count, and the later line counts
/// as `stdout_full`.
#[test]
fn a_dead_sink_leaves_no_count_in_its_queue() {
    let sink = Sink::new(false, Mode::Panics);
    let pipe = outlet(2, 1 << 20, &sink);
    put(&pipe, "boom\n");
    sink.entered();
    put_all(&pipe, &sink, vec!["b\n".into(), "c\n".into(), "d\n".into()]);
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 1);
    assert_eq!(queued(&pipe, Side::Out), 2);
    sink.set(true);
    until(&pipe, &sink, "the losses of the gone sink", |shared| {
        shared.total[Loss::WriterGone.index()].load(Ordering::Relaxed) >= 3
            && shared.reserved() == 0
            && shared.out.queued.load(Ordering::SeqCst) == 0
    });
    put(&pipe, "after\n");
    handed(&pipe, &sink);
    assert_eq!(lost(&pipe, Loss::WriterGone), 4);
    assert_eq!(lost(&pipe, Loss::StdoutFull), 1);
    assert_eq!(
        (queued(&pipe, Side::Pipe), queued(&pipe, Side::Out)),
        (0, 0)
    );
}

/// A thread `log` that panics with the pipe full leaves no count of a line in the pipe: the 4 lines
/// count as `writer_gone`, the pipe counts 0 lines, and a later line is lost as `writer_gone` too,
/// not as `queue_full` (review LS-C-001). Break: a permit that drops in an unwind keeps its count,
/// and the later line counts as `queue_full`.
#[test]
fn a_dead_distributor_leaves_no_count_in_the_pipe() {
    let sink = Sink::new(true, Mode::Fine);
    let lines = Bounds {
        lines: 4,
        bytes: 1 << 20,
    };
    let (pipe, receiver, ring) = Pipe::unstarted(lines, lines);
    put_all(&pipe, &sink, (0..4).map(|i| format!("{i}\n")).collect());
    assert_eq!(queued(&pipe, Side::Pipe), 4);
    pipe.shared().crash.store(true, Ordering::Relaxed);
    pipe.spawn(receiver, ring, sink.clone()).unwrap();
    until(
        &pipe,
        &sink,
        "the losses of the gone distributor",
        |shared| {
            shared.total[Loss::WriterGone.index()].load(Ordering::Relaxed) >= 4
                && shared.reserved() == 0
                && shared.pipe.queued.load(Ordering::SeqCst) == 0
        },
    );
    put(&pipe, "after\n");
    assert_eq!(lost(&pipe, Loss::WriterGone), 5);
    assert_eq!(lost(&pipe, Loss::QueueFull), 0);
    assert_eq!(
        (queued(&pipe, Side::Pipe), queued(&pipe, Side::Out)),
        (0, 0)
    );
    assert_eq!(sink.text(), "");
}

/// The slot of a barrier is back before its drain ends, even where the slot is slow to go back,
/// so a drain right after it finds every slot free (review LS-A-002). Break: the end of the channel
/// of answers before the slot in `Barrier`, and the drain ends while the slot is still taken.
#[test]
fn a_slot_is_back_before_its_drain_ends() {
    let sink = Sink::new(true, Mode::Fine);
    let pipe = queues(16, 1 << 20, &sink);
    pipe.shared().slow_slot.store(true, Ordering::Relaxed);
    put(&pipe, "one\n");
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(barriers(&pipe), 0);
}

/// The ring of recent lines as the thread `log` writes it. Its hooks are in a debug build alone.
#[cfg(debug_assertions)]
mod ring;

mod to_file;
