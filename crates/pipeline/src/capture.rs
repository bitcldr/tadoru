//! The capture of the log in a test (task 31 of `11-console-parity/02-allow-and-block-lists.md`).
//!
//! `tracing` keeps one interest per log line for the whole process. Where one subscriber alone is
//! registered, the first thread that meets a line decides that interest by its own subscriber. A
//! thread of another test has none, so it decides "never", and the capture of a test on its own
//! thread then loses the line. Under the load of the whole suite, that lost a line that a test
//! waits for. A second subscriber that never goes, made before the first capture, makes every live
//! subscriber, the capture included, decide each line that is met after it. Every test of this
//! crate that reads a log takes it from [`logging`].

use std::sync::{Arc, Mutex};

/// The bytes that a log of a test writes.
#[derive(Clone, Default)]
pub(crate) struct Kept(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Kept {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl Kept {
    /// What the log wrote so far, as text.
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(
            &self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned()
    }
}

/// Keep a second subscriber registered for the whole run of the tests, once.
fn registered_beside() {
    static BESIDE: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    BESIDE.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new()));
}

/// The log, with no colours, of what runs on this thread while the guard lives, at `level` and
/// above.
pub(crate) fn logging(level: tracing::Level) -> (Kept, tracing::subscriber::DefaultGuard) {
    registered_beside();
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(level)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    // Another test may have cached "nobody listens" for a line before this subscriber existed.
    tracing::callsite::rebuild_interest_cache();
    (kept, guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A capture holds a line that another thread met first, and not the line of that thread. The
    /// body runs in a child process of this binary with one test thread, so its capture is the
    /// first subscriber that the child registers, whatever other tests of this run hold. Break:
    /// take `registered_beside` out of `logging`.
    #[test]
    fn a_capture_holds_a_line_that_another_thread_met_first() {
        const CHILD: &str = "TADORU_TEST_CAPTURE_CHILD";
        const LINE: &str = "a line that another thread met first";
        if std::env::var_os(CHILD).is_some() {
            fn warn() {
                tracing::warn!("a line that another thread met first");
            }
            let (kept, _logging) = logging(tracing::Level::WARN);
            // The first sight of the line is on a thread with no subscriber of its own.
            std::thread::spawn(warn).join().unwrap();
            warn();
            let text = kept.text();
            assert_eq!(text.matches(LINE).count(), 1, "{text}");
            return;
        }
        let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
        let test = format!("{module}::a_capture_holds_a_line_that_another_thread_met_first");
        // One handle for both streams, so they share its offset rather than overwrite each other.
        let said = tempfile::NamedTempFile::new().unwrap();
        let out = said.reopen().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child of {test} did not end within a minute");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let text = std::fs::read_to_string(said.path()).unwrap();
        assert!(status.success(), "{status}: {text}");
        // The child ran the test, rather than a filter that matched nothing.
        assert!(text.contains("1 passed; 0 failed"), "{text}");
    }
}
