//! The helpers of the tests of `config`: the log that a run writes, the row of a witness of a
//! catalog zone, and a run as a build from before the refusal of a listed `onion` forwarder. The
//! tests of the moved rules keep their own copies, because a test of one crate cannot reach the
//! tests of another.

use dns_proto::{Name, Serial};
use zone::ZoneId;

/// What `run` logs at the level of a warning and above.
pub(crate) fn logged(run: impl FnOnce()) -> String {
    let (dispatch, read) = capture();
    tracing::dispatcher::with_default(&dispatch, run);
    read()
}

/// What `run` logs at the level of an information and above.
#[cfg(unix)]
pub(crate) fn informed(run: impl FnOnce()) -> String {
    let (dispatch, read) = capture_from(tracing::Level::INFO);
    tracing::dispatcher::with_default(&dispatch, run);
    read()
}

/// A dispatcher that keeps what is logged at the level of a warning and above, for a test that
/// logs from more than one thread, and a reader of what it kept so far.
pub(crate) fn capture() -> (tracing::Dispatch, impl Fn() -> String) {
    capture_from(tracing::Level::WARN)
}

fn capture_from(level: tracing::Level) -> (tracing::Dispatch, impl Fn() -> String) {
    use std::sync::{Arc, Mutex};

    /// Somewhere to keep what was logged, so the test can read it.
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);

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

    // A second dispatcher alive for the whole test binary. With one dispatcher registered,
    // `tracing` reads the interest of a callsite that it meets for the first time from the
    // default of the thread that meets it. Another test thread, with no subscriber, can meet a
    // callsite of this test first while it logs, and the callsite then reads as never wanted.
    // With two, the interest comes from every dispatcher alive, this one included
    // (`Kept::subscriber` of `crates/tasks/src/aname.rs` holds it the same way).
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_max_level(level)
        .finish();
    let read = move || {
        String::from_utf8_lossy(
            &kept
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
        .into_owned()
    };
    (tracing::Dispatch::new(subscriber), read)
}

/// The lookup of a witness whose one row, of `catalog.invalid`, holds the serial `serial` and the
/// digest of the build with no member at that serial with the refresh and the retry of `timers`.
pub(crate) fn row_at(
    serial: u32,
    (refresh, retry): (u32, u32),
) -> impl Fn(&Name<'_>) -> Option<zone::Witnessed> {
    let apex = Name::from_text("catalog.invalid").unwrap();
    let timers = zone::catalog::Timers::new(refresh, retry);
    let id = ZoneId::new("catalog").unwrap();
    let build = zone::catalog::build(id, apex.clone(), &[], Serial::new(serial), timers).unwrap();
    let row = zone::Witnessed::new(
        Serial::new(serial),
        Serial::new(serial),
        Some(build.digest()),
        zone::ContentDigest::VERSION,
        zone::RowState::Served,
    )
    .unwrap();
    move |asked| (asked.wire().to_ascii_lowercase() == apex.wire()).then_some(row)
}

/// The refresh and the retry of the built-in `[zones]`.
pub(crate) const BUILT_IN: (u32, u32) = (3600, 900);

/// Run `body` as a build from before the refusal of a listed `onion` forwarder, on this thread,
/// through the public hook. The hook goes off again when `body` returns or unwinds. The hook of
/// `settings` builds here with debug assertions alone.
#[cfg(debug_assertions)]
pub(crate) fn as_older_build<T>(body: impl FnOnce() -> T) -> T {
    struct Off;
    impl Drop for Off {
        fn drop(&mut self) {
            settings::take_onion_as_an_older_build_for_tests(false);
        }
    }
    settings::take_onion_as_an_older_build_for_tests(true);
    let _off = Off;
    body()
}
