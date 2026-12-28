//! The writer of standard error, with a sink that a test can hold shut. Each call that a broken
//! writer can make wait runs on a thread of its own, with a deadline, and a miss opens the sink and
//! fails the test, so no test holds the run. The installed hook runs in a child process of this
//! test binary, so the hook of the process that runs the tests stays as it is.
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

    /// Let the next `writes` writes of a shut sink through.
    fn allow(&self, writes: usize) {
        self.0.gate.lock().unwrap().permits += writes;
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

/// Send `text` the way the hook sends a panic message, on a thread of its own.
fn panicked(errors: &Errors, sink: &Sink, text: &str) -> (Sent, Duration) {
    let errors = errors.clone();
    let text = text.to_string();
    bounded(sink, "a panic message", move || {
        let Some(slot) = errors.shared().slot() else {
            return Sent::Dropped;
        };
        errors.send(text.into_bytes(), slot, Wait::UnlessStalled)
    })
}

/// [`Errors::print`] on a thread of its own.
fn printed(errors: &Errors, sink: &Sink, text: &str) -> (Sent, Duration) {
    let errors = errors.clone();
    let text = text.to_string();
    bounded(sink, "a print", move || {
        errors.print(format_args!("{text}"))
    })
}

/// Sleep past the bound of the write in progress. The wait of a caller begins a moment before the
/// write of its message, so the write has been held for a little less than the bound when the wait
/// ends, and the next caller would wait that little.
fn past_the_bound() {
    std::thread::sleep(BOUND / 2);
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

/// A healthy standard error has the whole message before the call returns: the bytes are in the
/// sink each time `Written` comes back. Break: a call that returns before the write, and the bytes
/// are not there yet (a panic message lost at the exit).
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
        let (sent, _) = panicked(&errors, &sink, "a panic\n");
        assert_eq!(sent, Sent::Written);
        expected.push_str("a panic\n");
        assert_eq!(sink.text(), expected);
    }
}

/// A held standard error: the first message waits the bound and no more, the next panic does not
/// wait at all, and the last line of a start still waits its own bound, in case standard error
/// comes back. Once the sink opens all come out in order, and a later message waits and is
/// written again. Breaks: a wait with no bound (the deadline fails it); a wait for each panic; a
/// last line that gives up with the panics; a stall that stays after the sink opens.
#[test]
fn a_held_standard_error_costs_one_bound() {
    let sink = Sink::new(false, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let (sent, took) = panicked(&errors, &sink, "first\n");
    assert_eq!(sent, Sent::TimedOut);
    assert!(took >= BOUND / 2 && took < BOUND * 5, "{took:?}");
    past_the_bound();
    let (sent, took) = panicked(&errors, &sink, "second\n");
    assert_eq!(sent, Sent::Waiting);
    assert!(took < BOUND / 2, "{took:?}");
    let (sent, took) = printed(&errors, &sink, "last\n");
    assert_eq!(sent, Sent::TimedOut);
    assert!(took >= BOUND / 2 && took < BOUND * 5, "{took:?}");
    sink.open();
    until(&sink, "the messages", || {
        sink.text() == "first\nsecond\nlast\n"
    });
    let (sent, _) = panicked(&errors, &sink, "third\n");
    assert_eq!(sent, Sent::Written);
    assert_eq!(sink.text(), "first\nsecond\nlast\nthird\n");
}

/// The first schedule: a message times out, then the write ends. A later print and a later panic
/// each wait for their own write and are written. The code stores no flag of a stall, so the race
/// of a flag stored after the write ended has no code to break. Break: a stall that is never
/// cleared when the held write ends, and the panic `after` returns `Waiting`.
#[test]
fn a_write_that_ends_after_a_timeout_leaves_no_stall() {
    let sink = Sink::new(false, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let (sent, _) = panicked(&errors, &sink, "late\n");
    assert_eq!(sent, Sent::TimedOut);
    sink.open();
    until(&sink, "the late message", || sink.text() == "late\n");
    let (sent, _) = printed(&errors, &sink, "tadoru: the last line\n");
    assert_eq!(sent, Sent::Written);
    let (sent, _) = panicked(&errors, &sink, "after\n");
    assert_eq!(sent, Sent::Written);
}

/// The second schedule: the write of A ends and the write of B is held, fresh. A panic then waits
/// again for at most the bound, because B is held anew, and the next one, once B has been held the
/// bound, does not wait. Break: a stall judged by A, so the panic after B starts does not wait at
/// all; or a stall that never ends, and the print below is not written.
#[test]
fn a_newer_held_write_is_judged_by_its_own_start() {
    let sink = Sink::new(false, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let (sent, _) = panicked(&errors, &sink, "a\n");
    assert_eq!(sent, Sent::TimedOut);
    past_the_bound();
    let (sent, _) = panicked(&errors, &sink, "b\n");
    assert_eq!(sent, Sent::Waiting);
    sink.allow(1);
    sink.entered();
    sink.entered();
    let (sent, took) = panicked(&errors, &sink, "c\n");
    assert_eq!(sent, Sent::TimedOut);
    assert!(took >= BOUND / 4 && took < BOUND * 5, "{took:?}");
    let (sent, took) = panicked(&errors, &sink, "d\n");
    assert_eq!(sent, Sent::Waiting);
    assert!(took < BOUND / 2, "{took:?}");
    sink.open();
    until(&sink, "every message", || sink.text() == "a\nb\nc\nd\n");
}

/// One message held in its write and eight that wait take every slot, so the tenth is dropped at
/// once, and the slots come back once the sink opens. The next message says how many were
/// dropped, and the one after it does not. Breaks: no slot taken before a message is made, and the
/// queue grows with no bound; drops that nothing counts.
#[test]
fn the_slots_bound_the_messages() {
    let sink = Sink::new(false, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let (sent, _) = panicked(&errors, &sink, "0\n");
    assert_eq!(sent, Sent::TimedOut);
    sink.entered();
    past_the_bound();
    for number in 1..SLOTS {
        let (sent, _) = panicked(&errors, &sink, &format!("{number}\n"));
        assert_eq!(sent, Sent::Waiting, "{number}");
    }
    assert_eq!(errors.slots_used(), SLOTS);
    let (sent, took) = panicked(&errors, &sink, "dropped\n");
    assert_eq!(sent, Sent::Dropped);
    assert!(took < BOUND / 2, "{took:?}");
    let (sent, _) = printed(&errors, &sink, "dropped too\n");
    assert_eq!(sent, Sent::Dropped);
    sink.open();
    let all: String = (0..SLOTS).map(|number| format!("{number}\n")).collect();
    until(&sink, "every message", || sink.text() == all);
    until(&sink, "the slots back", || errors.slots_used() == 0);
    let (sent, _) = printed(&errors, &sink, "after\n");
    assert_eq!(sent, Sent::Written);
    let (sent, _) = printed(&errors, &sink, "and after\n");
    assert_eq!(sent, Sent::Written);
    assert_eq!(
        sink.text(),
        format!(
            "{all}[messages dropped before this one, because {SLOTS} were held at once: 2]\n\
             after\nand after\n"
        )
    );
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

/// A panic message as the hook makes it, inside `limit`.
fn made(limit: usize, head: &Head<'_>, tail: &Tail<'_>) -> Vec<u8> {
    let mut out = Bounded::new(limit);
    let _ = out.write_str("\n");
    message(out, head, tail)
}

fn head<'a>(payload: &'a str, location: &'a Location<'a>) -> Head<'a> {
    Head {
        name: "named-one",
        tid: Some(4242),
        task: None,
        location: Some(location),
        payload,
    }
}

/// The form of a message: the head of std, then the note on the first panic.
#[test]
fn a_message_has_the_form_of_std() {
    let location = Location::caller();
    let text = String::from_utf8(made(MESSAGE, &head("a payload", location), &Tail::Note)).unwrap();
    assert_eq!(
        text,
        format!(
            "\nthread 'named-one' (4242) panicked at {location}:\na payload\nnote: run with \
             `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
        )
    );
    let text = String::from_utf8(made(
        MESSAGE,
        &Head {
            tid: None,
            ..head("a payload", location)
        },
        &Tail::Nothing,
    ))
    .unwrap();
    assert_eq!(
        text,
        format!("\nthread 'named-one' panicked at {location}:\na payload\n")
    );
    // A panic of a task of tokio names the task, as the log line of its end does.
    let text = String::from_utf8(made(
        MESSAGE,
        &Head {
            task: Some(42),
            ..head("a payload", location)
        },
        &Tail::Nothing,
    ))
    .unwrap();
    assert_eq!(
        text,
        format!("\nthread 'named-one' (4242) in the task 42 panicked at {location}:\na payload\n")
    );
}

/// The id that the panic hook reads inside a task of tokio is the id that the `JoinError` of that
/// task names, so the message on standard error and the log line of the end of the task name the
/// same task. Break: the id of the thread in place of the task.
#[test]
fn the_hook_and_the_end_of_a_task_name_the_same_task() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (seen, heard) = tokio::sync::oneshot::channel();
        let joined = tokio::spawn(async move {
            let id: Option<u64> = tokio::task::try_id().and_then(|id| id.to_string().parse().ok());
            let _ = seen.send(id);
            #[allow(clippy::panic)]
            {
                panic!("a test");
            }
        })
        .await;
        let error = joined.unwrap_err();
        let inside = heard.await.unwrap().expect("an id inside the task");
        let ended = crate::ended(&error).to_string();
        assert!(
            ended.contains(&format!("the task {inside} panicked")),
            "{ended}"
        );
    });
}

/// A payload far past the bound: the message keeps its head and the start of the payload, ends
/// with the mark of the cut, and stays inside the bound. A print is held to the same bound.
/// Break: a message cut after it was made whole, or not cut at all.
#[test]
fn a_long_payload_is_cut_at_the_bound() {
    let location = Location::caller();
    let payload = "x".repeat(4 * MESSAGE);
    let bytes = made(MESSAGE, &head(&payload, location), &Tail::Note);
    assert!(bytes.len() <= MESSAGE, "{}", bytes.len());
    assert!(bytes.capacity() <= MESSAGE, "{}", bytes.capacity());
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("\nthread 'named-one' (4242) panicked at "));
    assert!(text.contains(":\nxxxx"));
    assert!(text.ends_with(CUT));
    assert!(!text.contains("note: run with"));

    let sink = Sink::new(true, Mode::Fine);
    let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
    let (sent, _) = printed(&errors, &sink, &payload);
    assert_eq!(sent, Sent::Written);
    assert!(sink.text().len() <= MESSAGE);
    assert!(sink.text().ends_with(CUT));
}

/// A backtrace far past the bound: the payload stays whole and the backtrace is cut. Break: the
/// backtrace before the payload, which then pushes it out.
#[test]
fn a_long_backtrace_is_cut_after_the_payload() {
    struct Long;
    impl fmt::Display for Long {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            writeln!(
                formatter,
                "   0: std::sys::backtrace::__rust_end_short_backtrace"
            )?;
            for frame in 1..100_000 {
                writeln!(formatter, "{frame:4}: some::frame::of::the::stack")?;
            }
            Ok(())
        }
    }
    let location = Location::caller();
    let text = String::from_utf8(made(
        MESSAGE,
        &head("the whole payload", location),
        &Tail::Trace(&Long, Style::Short),
    ))
    .unwrap();
    assert!(text.len() <= MESSAGE);
    assert!(text.contains(":\nthe whole payload\nstack backtrace:\n   0: some::frame"));
    assert!(text.ends_with(CUT));
}

/// A bound that falls inside a character of three bytes cuts before it, so the message stays
/// UTF-8. Break: a cut at the byte, and the message does not read.
#[test]
fn a_cut_falls_on_a_character() {
    let location = Location::caller();
    let payload = "€".repeat(1000);
    for limit in 200..230 {
        let bytes = made(limit, &head(&payload, location), &Tail::Nothing);
        assert!(bytes.len() <= limit, "{limit}: {}", bytes.len());
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.ends_with(CUT), "{limit}");
    }
}

#[test]
fn the_style_follows_rust_backtrace() {
    assert_eq!(Style::of(None), Style::Off);
    assert_eq!(Style::of(Some(OsStr::new("0"))), Style::Off);
    assert_eq!(Style::of(Some(OsStr::new("1"))), Style::Short);
    assert_eq!(Style::of(Some(OsStr::new("full"))), Style::Full);
    assert_eq!(Style::of(Some(OsStr::new("yes"))), Style::Short);
}

/// The variable that makes [`as_child`] do its case.
const CHILD: &str = "TADORU_ERRORS_CHILD";

/// How long a child process gets. It only ends a child that hangs. A child that prints a backtrace reads
/// the debug information of the whole test program, which takes seconds on a machine with much to do.
const CHILD_DEADLINE: Duration = Duration::from_secs(120);

/// Run [`as_child`] with `case` in a child process of this binary, with a deadline of its own, and
/// give whether it passed and its standard output.
fn child(case: &str, backtrace: &str) -> (bool, String) {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "logging::errors::tests::as_child",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, case)
        .env("RUST_BACKTRACE", backtrace)
        .env_remove("RUST_LIB_BACKTRACE")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut running = command.spawn().unwrap();
    let mut stdout = running.stdout.take().unwrap();
    let (sent, read) = mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = io::Read::read_to_string(&mut stdout, &mut text);
        let _ = sent.send(text);
    });
    let deadline = Instant::now() + CHILD_DEADLINE;
    let status = loop {
        if let Some(status) = running.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = running.kill();
            let _ = running.wait();
            panic!("the child {case} did not end within {CHILD_DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let text = read.recv_timeout(CHILD_DEADLINE).unwrap_or_default();
    (status.success(), text)
}

/// The installed hook, in a child: a panic of a named thread reaches standard error with its name,
/// its id, its place and its payload. Break: a hook that loses or changes the message.
#[test]
fn the_hook_writes_a_panic() {
    let (passed, text) = child("named", "0");
    assert!(passed, "{text}");
    let message = text
        .split_once("recorded:")
        .map(|(_, recorded)| recorded)
        .unwrap_or_default();
    if cfg!(target_os = "linux") {
        assert!(message.contains("\nthread 'named-one' ("), "{text}");
        assert!(message.contains(") panicked at "), "{text}");
    } else {
        assert!(
            message.contains("\nthread 'named-one' panicked at "),
            "{text}"
        );
    }
    assert!(message.contains("errors/tests.rs"), "{text}");
    assert!(message.contains(":\na payload of the child\n"), "{text}");
    assert!(
        message.contains("note: run with `RUST_BACKTRACE=1`"),
        "{text}"
    );
}

/// The installed hook, in a child: the thread `errors` panics in its write, and the hook on that
/// thread returns at once, so the print that the panic cut answers within a fraction of the bound
/// of 3 seconds. Break: no check of the thread at the start of the hook, and the hook waits the
/// bound for its own message.
#[test]
fn the_hook_on_the_writer_returns_at_once() {
    let (passed, text) = child("writer", "0");
    assert!(passed, "{text}");
    let millis: u64 = text
        .split_once("took:")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|number| number.parse().ok())
        .unwrap_or(u64::MAX);
    assert!(text.contains("sent: WriterGone"), "{text}");
    assert!(millis < 1000, "{text}");
}

/// The cases that [`child`] runs. Without the variable, it does nothing.
#[test]
#[ignore = "run by child()"]
fn as_child() {
    let Some(case) = std::env::var_os(CHILD) else {
        return;
    };
    match case.to_str() {
        Some("named") => {
            let sink = Sink::new(true, Mode::Fine);
            let errors = Errors::with_sink(bounds(), sink.clone()).unwrap();
            std::panic::set_hook(Box::new(errors.hook()));
            let ended = std::thread::Builder::new()
                .name("named-one".to_string())
                .spawn(|| panic!("a payload of the child"))
                .unwrap()
                .join();
            let _ = std::panic::take_hook();
            assert!(ended.is_err());
            println!("recorded:{}", sink.text());
        }
        Some("writer") => {
            let sink = Sink::new(true, Mode::Panics);
            let errors = Errors::with_sink(
                Bounds {
                    wait: Duration::from_secs(3),
                    ..bounds()
                },
                sink,
            )
            .unwrap();
            std::panic::set_hook(Box::new(errors.hook()));
            let start = Instant::now();
            let sent = errors.print(format_args!("a line that the panic cuts\n"));
            let took = start.elapsed();
            let _ = std::panic::take_hook();
            println!("sent: {sent:?} took: {}", took.as_millis());
        }
        _ => panic!("no such case"),
    }
}

/// The installed hook, in a child, with `RUST_BACKTRACE=1`: the short backtrace starts at the code
/// that panicked, not in the hook or the panic machinery, and ends where the thread began. Break:
/// the backtrace written whole, which starts with the frames of `Errors::panicked`.
#[test]
fn the_short_backtrace_starts_where_the_panic_is() {
    let (passed, text) = child("named", "1");
    assert!(passed, "{text}");
    let trace = text
        .split_once("stack backtrace:\n")
        .map(|(_, trace)| trace)
        .unwrap_or_default();
    assert!(trace.starts_with("   0: "), "{text}");
    assert!(trace.contains("as_child"), "{text}");
    assert!(!trace.contains("Errors::panicked"), "{text}");
    assert!(!trace.contains("rust_panic_with_hook"), "{text}");
    assert!(!trace.contains("__rust_begin_short_backtrace"), "{text}");
    assert!(trace.contains("note: Some details are omitted"), "{text}");
}

/// The filter of the short form, on a trace of the form of std: the frames between the two marks,
/// numbered from 0, with their places and their inlined names; nothing where the first mark is
/// missing; and a line longer than [`LINE`] cut, with its newline.
#[test]
fn the_short_frames_are_those_between_the_marks() {
    struct Trace(&'static str);
    impl fmt::Display for Trace {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(self.0)
        }
    }
    let shown = |trace: &'static str| {
        let mut out = Bounded::new(MESSAGE);
        let _ = ShortFrames::new(&mut out).write_all(&Trace(trace));
        String::from_utf8(out.finish()).unwrap()
    };
    let trace = "   0: tadoru::logging::errors::Errors::panicked\n             at errors.rs:1:1\n\
                 \x20  1: std::panicking::rust_panic_with_hook\n\
                 \x20  2: std::sys::backtrace::__rust_end_short_backtrace\n             at x.rs:2:2\n\
                 \x20  3: core::panicking::panic_fmt\n             at panicking.rs:3:3\n\
                 \x20  4: tadoru::start\n             at main.rs:4:4\n      tadoru::inlined\n\
                 \x20  5: std::sys::backtrace::__rust_begin_short_backtrace\n\
                 \x20  6: std::rt::lang_start\n";
    assert_eq!(
        shown(trace),
        "   0: core::panicking::panic_fmt\n             at panicking.rs:3:3\n\
         \x20  1: tadoru::start\n             at main.rs:4:4\n      tadoru::inlined\n"
    );
    assert_eq!(shown("   0: a\n   1: b\n"), "");
    let long: &'static str = Box::leak(
        format!(
            "   0: std::sys::backtrace::__rust_end_short_backtrace\n   1: {}\n",
            "x".repeat(2 * LINE)
        )
        .into_boxed_str(),
    );
    let text = shown(long);
    assert!(text.len() <= LINE + 1, "{}", text.len());
    assert!(
        text.starts_with("   0: xxx") && text.ends_with("x\n"),
        "{text}"
    );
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
        .join("docs/server");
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
