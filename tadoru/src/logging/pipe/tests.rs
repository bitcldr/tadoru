//! The queue of the log, with a sink that a test can hold shut. Each step that a broken queue can
//! make wait runs on a thread of its own, with a deadline, and a miss opens the sink and fails the
//! test, so no test holds the run.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Condvar, Mutex};

use config::{LogFormat, LogLevel};
use tracing::Dispatch;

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
            Mode::Fine => {
                self.0.written.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            Mode::Broken => Err(io::ErrorKind::BrokenPipe.into()),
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
        Ok(())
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

fn queue(lines: usize, sink: &Sink) -> Pipe {
    Pipe::with_bounds(Bounds { lines }, sink.clone()).unwrap()
}

fn lost(pipe: &Pipe, loss: Loss) -> u64 {
    pipe.shared().total[loss.index()].load(Ordering::Relaxed)
}

/// A drain on a thread of its own, whose answer the test reads.
fn draining(pipe: &Pipe) -> Receiver<Drained> {
    let (done, answer) = mpsc::channel();
    let pipe = pipe.clone();
    std::thread::spawn(move || {
        let _ = done.send(pipe.drain(DEADLINE));
    });
    answer
}

/// A log of the form `format` at `level` that writes into `pipe`.
fn logged(pipe: &Pipe, level: LogLevel, format: LogFormat) -> (Dispatch, crate::logging::Log) {
    let (subscriber, log) = crate::logging::build_from(None, None, (level, format), pipe.clone());
    (Dispatch::new(subscriber), log)
}

/// Log each of `messages` at `info` through `dispatch`, on a thread of its own.
fn log_all(dispatch: &Dispatch, sink: &Sink, messages: &[&'static str]) {
    let dispatch = dispatch.clone();
    let messages = messages.to_vec();
    bounded(sink, "a producer", move || {
        tracing::dispatcher::with_default(&dispatch, || {
            for message in messages {
                tracing::error!(target: "elsewhere", "{message}");
            }
        });
    });
}

/// A drain waits until the thread of the log wrote what was queued before it. While the sink is
/// held, it does not answer; once the sink opens, it says `Written`, and the sink holds every line,
/// byte for byte. Break: a drain that answers once its piece is in the queue.
#[test]
fn a_drain_waits_for_the_lines_before_it() {
    let sink = Sink::shut();
    let pipe = queue(16, &sink);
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

/// A queue of 4 lines, with one more in the hands of the thread, takes 4 lines and drops the next
/// 5 whole, on the thread that logs and without a wait. Break: a `send` that waits for room, and
/// the producer misses its deadline.
#[test]
fn a_full_queue_of_lines_drops_new_lines() {
    let sink = Sink::shut();
    let pipe = queue(4, &sink);
    put(&pipe, "0\n");
    sink.entered();
    put_all(&pipe, &sink, (1..10).map(|i| format!("{i}\n")).collect());
    assert_eq!(lost(&pipe, Loss::QueueFull), 5);
    sink.set(true);
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(sink.text(), "0\n1\n2\n3\n4\n");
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

/// A drain at a sink that never takes its write ends at its bound, and says so. Break: a wait for
/// the answer with no deadline, and the drain misses the deadline of the test.
#[test]
fn a_drain_at_a_held_sink_ends_at_its_bound() {
    let sink = Sink::shut();
    let pipe = queue(16, &sink);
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

/// A line keeps the form that was on when it was formatted, though the form changes while it
/// waits in the queue. Break: the text form for every event, and the second line is not JSON.
#[test]
fn a_queued_line_keeps_its_form() {
    let sink = Sink::shut();
    let pipe = queue(16, &sink);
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
/// else: each is counted, and a drain answers. Break: a failed write that is not counted.
#[test]
fn a_refused_write_is_counted() {
    let sink = Sink::new(true, Mode::Broken);
    let pipe = queue(16, &sink);
    put_all(&pipe, &sink, vec!["a\n".into(), "b\n".into(), "c\n".into()]);
    let draining = pipe.clone();
    let drained = bounded(&sink, "the drain", move || draining.drain(DEADLINE));
    assert_eq!(drained, Drained::Written);
    assert_eq!(lost(&pipe, Loss::WriteFailed), 3);
    assert_eq!(sink.text(), "");
}

/// A write that stops part way leaves one broken line, and the next line starts on a line of its
/// own. Break: no newline after a cut, and the next line runs on from the broken one.
#[test]
fn a_cut_write_leaves_the_next_line_whole() {
    let sink = Sink::new(true, Mode::Cut);
    let pipe = queue(16, &sink);
    put(&pipe, "first\n");
    put(&pipe, "second\n");
    assert_eq!(pipe.drain(DEADLINE), Drained::Written);
    assert_eq!(sink.text(), "fir\nsecond\n");
    assert_eq!(lost(&pipe, Loss::WriteFailed), 1);
}

/// A thread of the log that panics holds nobody: a drain ends within its bound, and a later line
/// is counted as lost to a gone writer. Break: a send to a gone writer that counts nothing, and the
/// producer misses its deadline.
#[test]
fn a_panic_of_the_writer_holds_nobody() {
    let sink = Sink::new(true, Mode::Panics);
    let pipe = queue(16, &sink);
    put(&pipe, "boom\n");
    let probing = pipe.clone();
    bounded(&sink, "the producer", move || {
        while lost(&probing, Loss::WriterGone) == 0 {
            put(&probing, "after\n");
            std::thread::sleep(Duration::from_millis(1));
        }
    });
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
        let pipe = queue(8, &sink);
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
        let lost: u64 = [Loss::QueueFull, Loss::WriteFailed, Loss::WriterGone]
            .into_iter()
            .map(|loss| lost(&pipe, loss))
            .sum();
        assert_eq!(
            lines.len() + usize::try_from(lost).unwrap(),
            1200,
            "seed {seed}"
        );
    }
}
