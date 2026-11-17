//! Tests of the terminal of `tadoru secret set` (11.07 task 10c), on a pseudoterminal. The reader
//! runs in a child process, this test binary again with one ignored test, so its handlers of the
//! signals never stay in the binary that runs the tests (review SS-A-003). Every wait has a
//! deadline.

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::termios::LocalModes;

use super::value::put;
use super::*;
use crate::cli::secret::terminal::{HOLD_DONE_READ, NO_SELF_STOP, REPORT_READS, RESTORE_FAILS};
use crate::cli::secret::value::read_value;

/// A marker that no fixed text of the command holds.
const MARKER: &str = "mark-7f3a9c01-value";

/// The longest wait of a test. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(10);

const PROMPT: &[u8] = b"the value of tls_pkcs12_password, which is not shown: ";

/// The variable that makes [`terminal_child`] run, with its case.
const CHILD: &str = "TADORU_SECRET_TERMINAL_CHILD";

/// The child: reads one value from its standard input, a terminal, and prints on its standard
/// output, a pipe, the mode at the prompt, the answer and whether the echo may be off. With the case
/// `restore-fails`, each restore of the mode fails.
#[test]
#[ignore = "the child process of the terminal tests, which they start"]
fn terminal_child() {
    let Ok(case) = std::env::var(CHILD) else {
        return;
    };
    let flag = match case.as_str() {
        "restore-fails" => Some(&RESTORE_FAILS),
        "hold-done-read" => Some(&HOLD_DONE_READ),
        "no-stop" => Some(&NO_SELF_STOP),
        _ => None,
    };
    if let Some(flag) = flag {
        flag.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    REPORT_READS.store(true, std::sync::atomic::Ordering::Relaxed);
    let stdin = std::io::stdin();
    let terminal = stdin.as_fd().try_clone_to_owned().unwrap();
    PROMPTED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let mode = rustix::termios::tcgetattr(&terminal).unwrap();
            let on = mode.local_modes.contains(LocalModes::ECHO);
            println!("echo at the prompt: {on}");
        }));
    });
    let read = read_value(stdin.as_fd(), stdin.as_fd(), NAME);
    println!(
        "value: {:?}",
        read.value.map(|value| value.expose().to_owned())
    );
    println!("echo kept off: {}", read.echo_kept_off);
}

/// A pseudoterminal: its main end, non-blocking, and its other end.
fn terminal() -> (OwnedFd, OwnedFd) {
    use rustix::pty::OpenptFlags;
    let main = rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
        .unwrap();
    rustix::pty::grantpt(&main).unwrap();
    rustix::pty::unlockpt(&main).unwrap();
    let name = rustix::pty::ptsname(&main, Vec::new()).unwrap();
    let other = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let flags = rustix::fs::fcntl_getfl(&main).unwrap();
    rustix::fs::fcntl_setfl(&main, flags | OFlags::NONBLOCK).unwrap();
    (main, other)
}

/// The child on the other end of a terminal, with what it prints in a pipe.
struct Asking {
    child: Child,
    main: OwnedFd,
    other: OwnedFd,
    shown: Vec<u8>,
    /// What the child printed so far, which a thread reads from its pipe.
    printed: Arc<Mutex<String>>,
    reading: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Asking {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Asking {
    /// Start the child of `case`, and wait for its prompt.
    fn start(case: &str) -> Self {
        let (main, other) = terminal();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cli::secret::tests::terminal::terminal_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, case)
            .stdin(Stdio::from(other.try_clone().unwrap()))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let printed = Arc::new(Mutex::new(String::new()));
        let mut stdout = child.stdout.take().unwrap();
        let into = Arc::clone(&printed);
        let reading = std::thread::spawn(move || {
            let mut chunk = [0u8; 256];
            while let Ok(read @ 1..) = stdout.read(&mut chunk) {
                into.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&chunk[..read]));
            }
        });
        let mut asking = Self {
            child,
            main,
            other,
            shown: Vec::new(),
            printed,
            reading: Some(reading),
        };
        asking.wait_for(PROMPT, 1);
        asking
    }

    /// Read the main end until it showed `what` `count` times.
    fn wait_for(&mut self, what: &[u8], count: usize) {
        let began = Instant::now();
        let mut chunk = [0u8; 256];
        while self
            .shown
            .windows(what.len())
            .filter(|seen| *seen == what)
            .count()
            < count
        {
            assert!(
                began.elapsed() < LIMIT,
                "the terminal did not show {:?}: {:?}",
                String::from_utf8_lossy(what),
                String::from_utf8_lossy(&self.shown)
            );
            match rustix::io::read(&self.main, &mut chunk) {
                Ok(read) if read > 0 => self.shown.extend_from_slice(&chunk[..read]),
                _ => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }

    /// What the main end shows now, without a wait.
    fn drain(&mut self) {
        let mut chunk = [0u8; 256];
        while let Ok(read @ 1..) = rustix::io::read(&self.main, &mut chunk) {
            self.shown.extend_from_slice(&chunk[..read]);
        }
    }

    fn type_in(&self, bytes: &[u8]) {
        put(self.main.as_fd(), bytes).unwrap();
    }

    fn signal(&self, signal: rustix::process::Signal) {
        rustix::process::kill_process(rustix::process::Pid::from_child(&self.child), signal)
            .unwrap();
    }

    /// Whether the child is stopped, by its state in `/proc`.
    fn stopped(&self) -> bool {
        std::fs::read_to_string(format!("/proc/{}/stat", self.child.id()))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(") ")
                    .map(|(_, rest)| rest.starts_with('T'))
            })
            .unwrap_or(false)
    }

    fn wait_until(&self, what: &str, done: impl Fn(&Self) -> bool) {
        let began = Instant::now();
        while !done(self) {
            assert!(began.elapsed() < LIMIT, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Whether the child printed `what` so far.
    fn has_printed(&self, what: &str) -> bool {
        self.printed.lock().unwrap().contains(what)
    }

    /// What the child printed, once it ended within the deadline.
    fn printed(&mut self) -> String {
        let began = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            assert!(began.elapsed() < LIMIT, "the child did not end");
            std::thread::sleep(Duration::from_millis(10));
        }
        // The pipe ends with the child, so the thread ends too.
        if let Some(reading) = self.reading.take() {
            reading.join().unwrap();
        }
        self.printed.lock().unwrap().clone()
    }

    fn echo(&self) -> bool {
        rustix::termios::tcgetattr(&self.other)
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO)
    }
}

fn holds(shown: &[u8], what: &[u8]) -> bool {
    shown.windows(what.len()).any(|seen| seen == what)
}

/// On a terminal the echo is off at the moment the prompt is written, nothing typed comes back, and
/// the mode is put back after the read. The control shows that a terminal with its echo on shows
/// the marker, so the check can fail. Break: the two lines of `quiet` and `ask` swapped.
#[test]
fn a_terminal_reads_the_value_with_its_echo_off_and_puts_it_back() {
    // The control: the same writes with no reader, and the echo on.
    let (main, _other) = terminal();
    put(main.as_fd(), format!("{MARKER}\n").as_bytes()).unwrap();
    let began = Instant::now();
    let mut shown = Vec::new();
    let mut chunk = [0u8; 256];
    while !holds(&shown, MARKER.as_bytes()) {
        assert!(
            began.elapsed() < LIMIT,
            "a terminal with its echo on shows what is typed"
        );
        match rustix::io::read(&main, &mut chunk) {
            Ok(read) if read > 0 => shown.extend_from_slice(&chunk[..read]),
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }

    let mut asking = Asking::start("plain");
    asking.type_in(format!("{MARKER}\n").as_bytes());
    let printed = asking.printed();
    assert!(printed.contains("echo at the prompt: false\n"), "{printed}");
    assert!(
        printed.contains(&format!("value: Ok({MARKER:?})\n")),
        "{printed}"
    );
    assert!(printed.contains("echo kept off: false\n"), "{printed}");
    asking.drain();
    assert!(
        !holds(&asking.shown, MARKER.as_bytes()),
        "{:?}",
        asking.shown
    );
    assert!(asking.echo());
}

/// A read on a terminal that ends with no value puts its mode back too. Break: the mode put back
/// only where a value came.
#[test]
fn a_terminal_whose_read_ends_with_no_value_gets_its_mode_back() {
    let mut asking = Asking::start("plain");
    // The end of the input, as Ctrl-D at the start of a line gives it.
    asking.type_in(b"\x04");
    let printed = asking.printed();
    assert!(printed.contains("value: Err(Bad(Empty))\n"), "{printed}");
    assert!(printed.contains("echo kept off: false\n"), "{printed}");
    assert!(asking.echo());
}

/// A restore of the mode that fails is said on every path: an empty value, bytes that are not
/// UTF-8, a hangup of the terminal, and a value that is read (review SS-X-003). Break: the
/// result of the restore kept on `Ok` alone.
#[test]
fn a_restore_that_fails_is_said_on_every_path() {
    for (typed, answer) in [
        (&b"\x04"[..], "value: Err(Bad(Empty))\n"),
        (&b"\xff\xfe\n"[..], "value: Err(NotUtf8)\n"),
        (&b"good\n"[..], "value: Ok(\"good\")\n"),
    ] {
        let mut asking = Asking::start("restore-fails");
        asking.type_in(typed);
        let printed = asking.printed();
        assert!(printed.contains(answer), "{printed}");
        assert!(printed.contains("echo kept off: true\n"), "{printed}");
    }
    // A hangup: the main end goes under the read. Linux gives the read an end of input or an
    // error, and either way the restore that failed is said.
    let mut asking = Asking::start("restore-fails");
    let (main, other) = terminal();
    drop(std::mem::replace(&mut asking.main, main));
    drop(other);
    let printed = asking.printed();
    assert!(
        printed.contains("value: Err(Input(") || printed.contains("value: Err(Bad(Empty))\n"),
        "{printed}"
    );
    assert!(printed.contains("echo kept off: true\n"), "{printed}");
}

/// A suspend stops the read and wipes what it read: a part of a value read before the suspend is
/// not in the value after the resume (review SS-X-002). Break: the read kept across the suspend.
#[test]
fn a_suspend_drops_what_was_typed_before_it() {
    let mut asking = Asking::start("plain");
    // `old` and Ctrl-D: the line discipline hands `old` to the read with no line break.
    asking.type_in(b"old\x04");
    asking.wait_until("the read takes `old`", |asking| {
        asking.has_printed("read 3 bytes")
    });
    asking.signal(rustix::process::Signal::TSTP);
    asking.wait_until("the child stops", Asking::stopped);
    asking.drain();
    assert!(
        !holds(&asking.shown, b"may still have its echo off"),
        "{:?}",
        String::from_utf8_lossy(&asking.shown)
    );
    assert!(asking.echo(), "the echo is back while it is stopped");
    asking.signal(rustix::process::Signal::CONT);
    asking.wait_for(PROMPT, 2);
    asking.type_in(b"new\n");
    let printed = asking.printed();
    assert!(printed.contains("value: Ok(\"new\")\n"), "{printed}");
}

/// A suspend whose restore fails says so before the process stops (review SS-X-003). Break: the
/// result of that restore dropped.
#[test]
fn a_suspend_whose_restore_fails_says_so_before_it_stops() {
    let mut asking = Asking::start("restore-fails");
    asking.signal(rustix::process::Signal::TSTP);
    asking.wait_until("the child stops", Asking::stopped);
    asking.wait_for(
        b"the terminal may still have its echo off: run `stty echo`",
        1,
    );
    asking.signal(rustix::process::Signal::CONT);
    asking.wait_for(PROMPT, 2);
    asking.type_in(b"v\n");
    let printed = asking.printed();
    assert!(printed.contains("value: Ok(\"v\")\n"), "{printed}");
}

/// A read that is done when a suspend has won its round: the value that it sent goes with the
/// receiver before the process stops, and the value after the resume is what is typed then
/// (review SS-Y-001). Break: the receiver dropped only after the resume.
#[test]
fn a_value_done_when_a_suspend_wins_is_dropped_before_the_stop() {
    let mut asking = Asking::start("hold-done-read");
    asking.type_in(b"old\n");
    asking.wait_until("the read takes `old`", |asking| {
        asking.has_printed("read 4 bytes")
    });
    asking.signal(rustix::process::Signal::TSTP);
    asking.wait_until("the child stops", Asking::stopped);
    let printed = asking.printed.lock().unwrap().clone();
    assert!(
        printed.contains("the read that was done is sent"),
        "{printed}"
    );
    assert!(
        printed.contains("the read of the round is dropped"),
        "the receiver goes before the stop: {printed}"
    );
    asking.signal(rustix::process::Signal::CONT);
    asking.wait_for(PROMPT, 2);
    asking.type_in(b"new\n");
    let printed = asking.printed();
    assert!(printed.contains("value: Ok(\"new\")\n"), "{printed}");
}

/// A resume that came before a suspend is no resume of it: the suspend waits for a new one before it
/// asks again. The child does not stop itself here, so the wait shows (review SS-Y-002). The
/// absence of a second prompt within half a second has its control in the break: without the
/// drain, the second prompt comes at once. Break: no drain of the resume before the stop.
#[test]
fn a_resume_before_the_suspend_is_no_resume_of_it() {
    let mut asking = Asking::start("no-stop");
    asking.signal(rustix::process::Signal::CONT);
    asking.signal(rustix::process::Signal::TSTP);
    std::thread::sleep(Duration::from_millis(500));
    asking.drain();
    let prompts = asking
        .shown
        .windows(PROMPT.len())
        .filter(|seen| *seen == PROMPT)
        .count();
    assert_eq!(prompts, 1, "{:?}", String::from_utf8_lossy(&asking.shown));
    asking.signal(rustix::process::Signal::CONT);
    asking.wait_for(PROMPT, 2);
    asking.type_in(b"v\n");
    let printed = asking.printed();
    assert!(printed.contains("value: Ok(\"v\")\n"), "{printed}");
}
