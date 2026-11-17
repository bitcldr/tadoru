//! The terminal of `tadoru secret set` (reviews SS-P-002, SS-P-003 and SS-X-002): the echo off before
//! the prompt shows, the signals at the prompt, a new read after a suspend, and the mode put back.

use std::os::fd::{AsFd as _, BorrowedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::termios::{LocalModes, OptionalActions, QueueSelector, Termios};
use tadoru_core::{BadValue, NodeSecret};
use zeroize::Zeroizing;

use super::value::{BUFFER, Read, Unread, trim, value_of};

/// The exit code of a cancel at the prompt, as a shell gives a command that SIGINT ended.
pub(crate) const CANCELLED: u8 = 130;

/// What the terminal says where it could not put its mode back.
pub(crate) const ECHO_KEPT_OFF: &str = "the terminal may still have its echo off: run `stty echo`";

/// How long a read waits for input before it looks whether it is to stop. A stop waits for it at
/// most this long.
const POLL: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 50_000_000,
};

/// A test makes each restore of the mode fail, so the words of a failed restore show.
#[cfg(test)]
pub(crate) static RESTORE_FAILS: AtomicBool = AtomicBool::new(false);

/// A test learns of each read of the terminal on standard output, so it knows that bytes were taken.
#[cfg(test)]
pub(crate) static REPORT_READS: AtomicBool = AtomicBool::new(false);

/// A test holds a read that is done until a suspend has won its round.
#[cfg(test)]
pub(crate) static HOLD_DONE_READ: AtomicBool = AtomicBool::new(false);

/// Set where a suspend or a cancel won a round.
#[cfg(test)]
static SUSPENDED: AtomicBool = AtomicBool::new(false);

/// A test leaves the process running at a suspend, which then waits for a resume all the same.
#[cfg(test)]
pub(crate) static NO_SELF_STOP: AtomicBool = AtomicBool::new(false);

/// The mode of a terminal, put back at the drop where nothing put it back before: the fallback for
/// a panic or an early return.
struct TerminalMode<'fd> {
    terminal: BorrowedFd<'fd>,
    saved: Termios,
    changed: bool,
}

impl TerminalMode<'_> {
    /// Turn the echo off and check that it is off, and drop what was typed before.
    fn quiet(&mut self) -> Result<(), Unread> {
        let mut quiet = self.saved.clone();
        quiet
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL);
        self.changed = true;
        set_mode(self.terminal, &quiet)
            .map_err(|errno| Unread::Echo(Some(errno.raw_os_error())))?;
        let now = rustix::termios::tcgetattr(self.terminal)
            .map_err(|errno| Unread::Echo(Some(errno.raw_os_error())))?;
        match now.local_modes.contains(LocalModes::ECHO) {
            true => Err(Unread::Echo(None)),
            false => Ok(()),
        }
    }

    /// Put the saved mode back, and drop what is typed and not read, so the rest of a line that was
    /// too long does not reach the shell. Whether it took.
    fn restore(&mut self) -> bool {
        #[cfg(test)]
        if RESTORE_FAILS.load(Ordering::Relaxed) {
            return false;
        }
        let restored = set_mode(self.terminal, &self.saved).is_ok();
        if restored {
            self.changed = false;
        }
        restored
    }
}

/// Set the mode of `terminal`, and drop what is typed and not read. The mode is set at once, with
/// no wait for the output to drain, and a set that a signal cuts is tried again.
fn set_mode(terminal: BorrowedFd<'_>, mode: &Termios) -> Result<(), Errno> {
    loop {
        match rustix::termios::tcsetattr(terminal, OptionalActions::Now, mode) {
            Err(Errno::INTR) => {}
            set => break set,
        }
    }?;
    loop {
        match rustix::termios::tcflush(terminal, QueueSelector::IFlush) {
            Err(Errno::INTR) => {}
            flushed => break flushed,
        }
    }
}

impl Drop for TerminalMode<'_> {
    fn drop(&mut self) {
        if self.changed {
            let _ = self.restore();
        }
    }
}

/// Ask on a terminal, and say whether its echo may have stayed off, on every path.
pub(super) fn terminal(input: BorrowedFd<'_>, prompt: BorrowedFd<'_>, secret: NodeSecret) -> Read {
    let mut echo_kept_off = false;
    let value = asked(input, prompt, secret, &mut echo_kept_off);
    Read {
        value,
        echo_kept_off,
    }
}

/// How one round of the question ended.
enum Round {
    /// The answer of the read: none where its thread ended without one.
    Read(Option<Option<Result<Zeroizing<Vec<u8>>, Unread>>>),
    Cancel,
    Suspend,
}

/// The handlers of the signals come first, then the echo goes off and is checked, and only then the
/// prompt shows, unbuffered: from the prompt on, nothing typed is echoed. A cancel puts the mode
/// back and ends with [`Unread::Cancelled`]. A suspend stops the read and wipes what it read, puts
/// the mode back, stops the process, and asks again on resume, with a new read. SIGKILL and a
/// SIGSTOP of another process cannot be caught, and leave the echo off. Each put-back that fails
/// sets `kept_off`.
fn asked(
    input: BorrowedFd<'_>,
    prompt: BorrowedFd<'_>,
    secret: NodeSecret,
    kept_off: &mut bool,
) -> Result<tadoru_core::Secret, Unread> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Unread::Signals(error.raw_os_error()))?;
    runtime.block_on(async {
        use tokio::signal::unix::{SignalKind, signal};
        let listen =
            |kind: SignalKind| signal(kind).map_err(|error| Unread::Signals(error.raw_os_error()));
        let mut interrupt = listen(SignalKind::interrupt())?;
        let mut terminate = listen(SignalKind::terminate())?;
        let mut hangup = listen(SignalKind::hangup())?;
        let mut quit = listen(SignalKind::quit())?;
        let mut suspend = listen(SignalKind::from_raw(rustix::process::Signal::TSTP.as_raw()))?;
        // The resume: a stop that this process sends itself can reach another of its threads first,
        // so this thread waits for the resume before it turns the echo off again.
        let mut resume = listen(SignalKind::from_raw(rustix::process::Signal::CONT.as_raw()))?;
        let saved = rustix::termios::tcgetattr(input)
            .map_err(|errno| Unread::Echo(Some(errno.raw_os_error())))?;
        let mut mode = TerminalMode {
            terminal: input,
            saved,
            changed: false,
        };
        loop {
            if let Err(unread) = mode.quiet().and_then(|()| ask(prompt, secret)) {
                *kept_off |= !mode.restore();
                return Err(unread);
            }
            // The read polls, so a stop ends it within [`POLL`], and it runs on a thread of its
            // own, with a descriptor of its own.
            let reading = rustix::io::fcntl_dupfd_cloexec(input, 0).map_err(|errno| {
                *kept_off |= !mode.restore();
                Unread::Input(Some(errno.raw_os_error()))
            })?;
            let stop = Arc::new(AtomicBool::new(false));
            let stopped = Arc::clone(&stop);
            let (sent, mut read) = tokio::sync::oneshot::channel();
            let thread = std::thread::spawn(move || {
                let bytes = read_line(reading.as_fd(), &stopped);
                // A test holds a read that is done until a suspend has won the round.
                #[cfg(test)]
                hold_until_suspended();
                let _ = sent.send(bytes);
            });
            let round = tokio::select! {
                bytes = &mut read => Round::Read(bytes.ok()),
                _ = interrupt.recv() => Round::Cancel,
                _ = terminate.recv() => Round::Cancel,
                _ = hangup.recv() => Round::Cancel,
                _ = quit.recv() => Round::Cancel,
                _ = suspend.recv() => Round::Suspend,
            };
            if !matches!(round, Round::Read(_)) {
                #[cfg(test)]
                SUSPENDED.store(true, Ordering::Release);
                // The receiver goes first, with a value that a read that was done sent to it, so
                // no value lives on past this round (review SS-Y-001). Then the read ends within
                // its poll, and what it holds is wiped when it drops: a send to the dropped
                // receiver gives the value back to the thread, which drops it.
                drop(read);
                #[cfg(test)]
                report("the read of the round is dropped");
                stop.store(true, Ordering::Release);
                let _ = thread.join();
            }
            match round {
                Round::Read(bytes) => {
                    *kept_off |= !mode.restore();
                    let _ = write_all(prompt, b"\n");
                    let bytes = match bytes {
                        Some(Some(bytes)) => bytes?,
                        // The read was not stopped, so an answer of a stop is no answer either.
                        Some(None) | None => return Err(Unread::Input(None)),
                    };
                    return value_of(bytes, secret);
                }
                Round::Cancel => {
                    *kept_off |= !mode.restore();
                    let _ = write_all(prompt, b"\n");
                    return Err(Unread::Cancelled);
                }
                Round::Suspend => {
                    // The mode of the shell while this is stopped. The claim stays held, as a
                    // stopped restore holds it. A mode that did not go back is said before the stop.
                    let restored = mode.restore();
                    *kept_off |= !restored;
                    let _ = write_all(prompt, b"\n");
                    if !restored {
                        let _ = write_all(
                            prompt,
                            format!("tadoru secret: {ECHO_KEPT_OFF}\n").as_bytes(),
                        );
                    }
                    // A resume that came before this suspend is no resume of it (review SS-Y-002).
                    while matches!(
                        tokio::time::timeout(std::time::Duration::ZERO, resume.recv()).await,
                        Ok(Some(()))
                    ) {}
                    if stop_this_process().is_ok() {
                        resume.recv().await;
                    }
                    // Resumed: the echo off again, then the prompt again, and a new read.
                }
            }
        }
    })
}

/// Stop this process, as a suspend does. A test can leave it running, and still waits for a resume.
fn stop_this_process() -> Result<(), Errno> {
    #[cfg(test)]
    if NO_SELF_STOP.load(Ordering::Relaxed) {
        return Ok(());
    }
    rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::STOP)
}

/// A test learns of a step on standard output.
#[cfg(test)]
fn report(step: &str) {
    if REPORT_READS.load(Ordering::Relaxed) {
        println!("{step}");
    }
}

/// Where a test holds a read that is done, wait until a suspend won the round, for 10 s at most.
#[cfg(test)]
fn hold_until_suspended() {
    if !HOLD_DONE_READ.load(Ordering::Relaxed) {
        return;
    }
    let began = std::time::Instant::now();
    while !SUSPENDED.load(Ordering::Acquire) && began.elapsed() < std::time::Duration::from_secs(10)
    {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    report("the read that was done is sent");
}

/// The bytes of a terminal until its first line break, the end of the input or a full buffer,
/// with one final line break removed. `None` where `stop` was set: what was read is wiped.
fn read_line(
    input: BorrowedFd<'_>,
    stop: &AtomicBool,
) -> Option<Result<Zeroizing<Vec<u8>>, Unread>> {
    let mut bytes = Zeroizing::new(vec![0u8; BUFFER]);
    let mut filled = 0;
    loop {
        if stop.load(Ordering::Acquire) {
            return None;
        }
        if filled == bytes.len() {
            return Some(Err(Unread::Bad(BadValue::TooLong)));
        }
        let mut ready = [PollFd::new(&input, PollFlags::IN)];
        match rustix::event::poll(&mut ready, Some(&POLL)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Ok(_) => {}
            Err(errno) => return Some(Err(Unread::Input(Some(errno.raw_os_error())))),
        }
        if stop.load(Ordering::Acquire) {
            return None;
        }
        match rustix::io::read(input, &mut bytes[filled..]) {
            Ok(0) => break,
            Ok(read) => {
                #[cfg(test)]
                report(&format!("read {read} bytes"));
                let start = filled;
                filled += read;
                if bytes[start..filled].contains(&b'\n') {
                    break;
                }
            }
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(errno) => return Some(Err(Unread::Input(Some(errno.raw_os_error())))),
        }
    }
    bytes.truncate(filled);
    trim(&mut bytes);
    Some(Ok(bytes))
}

/// Show the prompt, unbuffered and in full: the sign that the echo is off.
fn ask(prompt: BorrowedFd<'_>, secret: NodeSecret) -> Result<(), Unread> {
    // A test reads the mode here, at the moment of the prompt (review SS-A-001).
    #[cfg(test)]
    super::hook(&super::PROMPTED);
    write_all(
        prompt,
        format!("the value of {secret}, which is not shown: ").as_bytes(),
    )
    .map_err(|errno| Unread::Prompt(Some(errno.raw_os_error())))
}

/// Write all of `bytes` to `to`, with no buffer.
fn write_all(to: BorrowedFd<'_>, mut bytes: &[u8]) -> Result<(), Errno> {
    while !bytes.is_empty() {
        match rustix::io::write(to, bytes) {
            Ok(0) => return Err(Errno::IO),
            Ok(written) => bytes = &bytes[written..],
            Err(Errno::INTR) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}
