//! The writer of standard error, with a sink that a test can hold shut. Each call that a broken
//! writer can make wait runs on a thread of its own, with a deadline, and a miss opens the sink and
//! fails the test, so no test holds the run.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::mpsc;

use super::*;

/// The deadline of each step that can wait.
const DEADLINE: Duration = Duration::from_secs(10);

/// The bound of a wait in these tests.
const BOUND: Duration = Duration::from_millis(500);

fn bounds() -> Bounds {
    Bounds {
        wait: BOUND,
        slots: SLOTS,
        message: MESSAGE,
    }
}

/// How a [`Sink`] takes a write.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Fine,
    /// It refuses each write, as a pipe with no reader does.
    Broken,
    /// It takes half of the first write, then refuses the rest.
    Cut,
    /// It takes at most 3 bytes of each write.
    Short,
    /// It panics.
    Panics,
}

struct Gate {
    open: bool,
    permits: usize,
}

struct Inner {
    written: Mutex<Vec<u8>>,
    gate: Mutex<Gate>,
    turned: Condvar,
    entered: Mutex<mpsc::Sender<()>>,
    entries: Mutex<mpsc::Receiver<()>>,
    mode: Mode,
    /// A writer to call from inside a write, on the thread `errors`, and what it answered.
    inner: Mutex<Option<Errors>>,
    answered: Mutex<Option<Sent>>,
}

/// A standard error that keeps what it gets, and that a test can hold shut. A write into a shut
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
            mode,
            inner: Mutex::new(None),
            answered: Mutex::new(None),
        }))
    }

    fn open(&self) {
        self.0.gate.lock().unwrap().open = true;
        self.0.turned.notify_all();
    }

    /// Wait until the thread `errors` is held in a write.
    fn entered(&self) {
        if self
            .0
            .entries
            .lock()
            .unwrap()
            .recv_timeout(DEADLINE)
            .is_err()
        {
            self.open();
            panic!("the thread `errors` did not reach the sink");
        }
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.written.lock().unwrap().clone()).unwrap()
    }
}

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(errors) = self.0.inner.lock().unwrap().take() {
            *self.0.answered.lock().unwrap() =
                Some(errors.print(format_args!("from the writer itself")));
        }
        let shut = |gate: &mut Gate| !gate.open && gate.permits == 0;
        let mut gate = self.0.gate.lock().unwrap();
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
        let mut written = self.0.written.lock().unwrap();
        match self.0.mode {
            Mode::Fine => {
                written.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            Mode::Short => {
                let taken = bytes.len().min(3);
                written.extend_from_slice(&bytes[..taken]);
                Ok(taken)
            }
            Mode::Broken => Err(io::ErrorKind::BrokenPipe.into()),
            Mode::Cut if written.is_empty() => {
                let half = bytes.len() / 2;
                written.extend_from_slice(&bytes[..half]);
                Ok(half)
            }
            Mode::Cut => Err(io::Error::other("the disk is full")),
            Mode::Panics => panic!("a sink that panics"),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Run `work` on a thread of its own, and give its result and how long it took, within the
/// deadline. A miss opens `sink`, so nothing stays held, and fails the test.
fn bounded<T: Send + 'static>(
    sink: &Sink,
    what: &str,
    work: impl FnOnce() -> T + Send + 'static,
) -> (T, Duration) {
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || {
        let start = Instant::now();
        let value = work();
        let _ = done.send((value, start.elapsed()));
    });
    match result.recv_timeout(DEADLINE) {
        Ok(value) => value,
        Err(_) => {
            sink.open();
            panic!("{what} did not end within {DEADLINE:?}");
        }
    }
}

/// [`Errors::print`] on a thread of its own.
fn printed(errors: &Errors, sink: &Sink, text: &str) -> (Sent, Duration) {
    let errors = errors.clone();
    let text = text.to_string();
    bounded(sink, "a print", move || {
        errors.print(format_args!("{text}"))
    })
}

/// Wait until `check` holds, within the deadline.
fn until(sink: &Sink, what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    while !check() {
        if Instant::now() >= deadline {
            sink.open();
            panic!("{what} within {DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A healthy standard error has the whole line before the call returns: the bytes are in the sink
/// each time `Written` comes back. Break: a call that returns before the write, and the bytes are
/// not there yet (the line lost at the exit).
#[test]
fn a_message_is_written_before_the_call_returns() {
    let sink = Sink::new(true, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let mut expected = String::new();
    for _ in 0..50 {
        let (sent, _) = printed(&errors, &sink, "one line\n");
        assert_eq!(sent, Sent::Written);
        expected.push_str("one line\n");
        assert_eq!(sink.text(), expected);
    }
}

/// A held standard error: the line waits the bound and no more, and is written once the sink
/// opens, and a later line waits and is written again. Breaks: a wait with no bound (the deadline
/// fails it); a writer that stays held after the sink opens.
#[test]
fn a_held_standard_error_costs_one_bound() {
    let sink = Sink::new(false, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let (sent, took) = printed(&errors, &sink, "first\n");
    assert_eq!(sent, Sent::TimedOut);
    assert!(took >= BOUND / 2 && took < BOUND * 5, "{took:?}");
    sink.open();
    until(&sink, "the first line", || sink.text() == "first\n");
    let (sent, _) = printed(&errors, &sink, "second\n");
    assert_eq!(sent, Sent::Written);
    assert_eq!(sink.text(), "first\nsecond\n");
}

/// One line held in its write and eight that wait take every slot, so the tenth is dropped at
/// once, and the slots come back once the sink opens. The next line says how many were dropped,
/// and the one after it does not. Breaks: no slot taken before a line is made, and the queue
/// grows with no bound; drops that nothing counts.
#[test]
fn the_slots_bound_the_messages() {
    let sink = Sink::new(false, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let (sent, _) = printed(&errors, &sink, "0\n");
    assert_eq!(sent, Sent::TimedOut);
    sink.entered();
    for number in 1..SLOTS {
        let (sent, _) = printed(&errors, &sink, &format!("{number}\n"));
        assert_eq!(sent, Sent::TimedOut, "{number}");
    }
    assert_eq!(errors.slots_used(), SLOTS);
    let (sent, took) = printed(&errors, &sink, "dropped\n");
    assert_eq!(sent, Sent::Dropped);
    assert!(took < BOUND / 2, "{took:?}");
    sink.open();
    let all: String = (0..SLOTS).map(|number| format!("{number}\n")).collect();
    until(&sink, "every line", || sink.text() == all);
    until(&sink, "the slots back", || errors.slots_used() == 0);
    let (sent, _) = printed(&errors, &sink, "after\n");
    assert_eq!(sent, Sent::Written);
    let (sent, _) = printed(&errors, &sink, "and after\n");
    assert_eq!(sent, Sent::Written);
    assert_eq!(
        sink.text(),
        format!(
            "{all}[messages dropped before this one, because {SLOTS} were held at once: 1]\n\
             after\nand after\n"
        )
    );
}

/// A line far past the bound is cut at it, and ends with the mark of the cut. Break: no cut, and
/// the slots hold no bound of bytes.
#[test]
fn a_long_line_is_cut_at_the_bound() {
    let sink = Sink::new(true, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let (sent, _) = printed(&errors, &sink, &"€".repeat(MESSAGE));
    assert_eq!(sent, Sent::Written);
    assert!(sink.text().len() <= MESSAGE);
    assert!(sink.text().starts_with("€€€"));
    assert!(sink.text().ends_with(CUT));
}

/// A sink that refuses, and one that takes half and then refuses, give `Failed`. A sink that
/// takes 3 bytes at a time gives `Written` and every byte. Break: an acknowledgment that ignores
/// the result of the write, and the refusals say `Written`.
#[test]
fn a_refused_write_is_failed() {
    for (mode, expected) in [
        (Mode::Broken, Sent::Failed),
        (Mode::Cut, Sent::Failed),
        (Mode::Short, Sent::Written),
    ] {
        let sink = Sink::new(true, mode);
        let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
        let (sent, _) = printed(&errors, &sink, "a line of some length\n");
        assert_eq!(sent, expected);
        if mode == Mode::Short {
            assert_eq!(sink.text(), "a line of some length\n");
        }
    }
}

/// A print on the thread `errors` itself, as the hook does when that thread panics, answers at
/// once. Break: no check of the thread, and it waits the bound for its own write.
#[test]
fn a_print_on_the_writer_answers_at_once() {
    let sink = Sink::new(true, Mode::Fine);
    let errors = Errors::with_sink(
        Bounds {
            wait: DEADLINE,
            ..bounds()
        },
        sink.clone(),
    )
    .unwrap();
    *sink.0.inner.lock().unwrap() = Some(errors.clone());
    let (sent, took) = printed(&errors, &sink, "outside\n");
    assert_eq!(sent, Sent::Written);
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert_eq!(*sink.0.answered.lock().unwrap(), Some(Sent::OnWriter));
    assert_eq!(sink.text(), "outside\n");
}

/// A writer whose sink panics ends, and every later message answers at once. Break: a wait on
/// a thread that ended, which only the bound ends.
#[test]
fn a_writer_that_ended_answers_at_once() {
    let sink = Sink::new(true, Mode::Panics);
    let errors = Errors::with_sink(
        Bounds {
            wait: DEADLINE,
            ..bounds()
        },
        sink.clone(),
    )
    .unwrap();
    let (sent, _) = printed(&errors, &sink, "lost\n");
    assert_eq!(sent, Sent::WriterGone);
    let (sent, took) = printed(&errors, &sink, "lost too\n");
    assert_eq!(sent, Sent::WriterGone);
    assert!(took < Duration::from_secs(1), "{took:?}");
    until(&sink, "the slots back", || errors.slots_used() == 0);
}

/// Eight threads print at once: each message is written, whole and in one piece. Break: a
/// message written in parts between others.
#[test]
fn messages_at_once_do_not_mix() {
    let sink = Sink::new(true, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let texts: Vec<String> = (0..8)
        .map(|number| format!("{}\n", char::from(b'a' + number).to_string().repeat(4000)))
        .collect();
    let handles: Vec<_> = texts
        .iter()
        .map(|text| {
            let errors = errors.clone();
            let sink = sink.clone();
            let text = text.clone();
            std::thread::spawn(move || printed(&errors, &sink, &text).0)
        })
        .collect();
    for handle in handles {
        assert_eq!(handle.join().unwrap(), Sent::Written);
    }
    let all = sink.text();
    assert_eq!(all.len(), texts.iter().map(String::len).sum::<usize>());
    for text in &texts {
        assert!(all.contains(text.as_str()));
    }
}

/// A last line that fits the bound of 64 KiB, to the byte, is written whole, and one byte more is
/// cut, with the mark inside the bound. The lengths, the bound and the mark are written out, as the
/// manual gives them, so a change of the constants fails here. Breaks: room for the mark kept from
/// every message, and a line of exactly 64 KiB is cut; a bound past 64 KiB, and the line of one
/// byte more is whole.
#[test]
fn a_line_that_fits_is_not_cut() {
    let mark = "\n[the message was cut at 64 KiB]\n";
    for (length, whole) in [(65_535, true), (65_536, true), (65_537, false)] {
        let sink = Sink::new(true, Mode::Fine);
        let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
        let (sent, _) = printed(&errors, &sink, &"y".repeat(length));
        assert_eq!(sent, Sent::Written);
        let text = sink.text();
        assert!(text.len() <= 65_536, "{length}: {}", text.len());
        assert_eq!(!text.ends_with(mark), whole, "{length}");
        if whole {
            assert_eq!(text.len(), length);
        }
    }
    // Text that crosses the bound after a part that already fills the room of the mark.
    let mut out = Bounded::new(300);
    let _ = out.write_str(&"€".repeat(95));
    let _ = out.write_str("over the bound, and well past it");
    let text = String::from_utf8(out.finish()).unwrap();
    assert!(text.len() <= 300 && text.ends_with(CUT), "{}", text.len());
}

/// The last line is formatted into its bounded buffer, so a value whose text is far past the bound
/// is asked for no more than fits, and no copy of all of it is made. Break: the line formatted
/// whole first, with `format!`, and every part of the value is asked for.
#[test]
fn a_long_last_line_is_never_made_whole() {
    struct Huge(AtomicUsize);
    impl fmt::Display for Huge {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            let part = "z".repeat(1024);
            for _ in 0..10_000 {
                self.0.fetch_add(1, Ordering::Relaxed);
                formatter.write_str(&part)?;
            }
            Ok(())
        }
    }
    let sink = Sink::new(true, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let huge = Huge(AtomicUsize::new(0));
    let sent = errors.print(format_args!("tadoru: {huge}\n"));
    assert_eq!(sent, Sent::Written);
    let asked = huge.0.load(Ordering::Relaxed);
    assert!(asked <= MESSAGE / 1024 + 1, "{asked}");
    assert!(sink.text().starts_with("tadoru: zzz") && sink.text().ends_with(CUT));
}

/// The pages of the manual give the bounds of this file: the wait, the slots, the size of a
/// message and the mark of a cut. Breaks: a constant changed and the pages left as they were;
/// `MESSAGE` past 64 KiB.
#[test]
fn the_manual_gives_the_bounds() {
    let manual = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("manual");
    let page = std::fs::read_to_string(manual.join("observability.md")).unwrap();
    let folded = page.split_whitespace().collect::<Vec<_>>().join(" ");
    let words = [
        "Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten",
    ];
    let slots = words.get(SLOTS).copied().unwrap_or("Many");
    assert!(
        folded.contains(&format!("{slots} messages at most")),
        "{SLOTS}"
    );
    // The manual says 64 KiB, and the bound is that to the byte: `MESSAGE / 1024` alone would
    // take any value up to 66 559.
    assert_eq!(MESSAGE, 65_536);
    assert!(folded.contains("longer than 64 KiB"));
    assert!(folded.contains(&format!("{} second at most", WAIT.as_secs())));
    assert_eq!(CUT, "\n[the message was cut at 64 KiB]\n");
    assert!(folded.contains("[the message was cut at 64 KiB]"));
}
