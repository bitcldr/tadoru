//! The pace of the waits of a rollover. A test of the whole server cannot wait for days, so a test build
//! can make each day of a wait 10 seconds. Every other build keeps each wait.

use std::time::Duration;

/// How long a wait of `length` is in this process: `length` itself, outside a test of the whole server.
#[inline]
pub fn of(length: Duration) -> Duration {
    hooks::of(length)
}

// Both halves name the same item: a build with both modules, or with none, does not compile, so
// neither gate can go alone.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod hooks {
    use std::time::Duration;

    /// How many seconds of a wait are one second here: a day is 10 seconds.
    const TIMES: u64 = 24 * 60 * 60 / 10;
    /// No wait is shorter, so a task that waits for the next look does not run all the time.
    const SHORTEST: u64 = 2;

    /// How long a wait of `length` is: `length` itself, or a short one where the process started with
    /// `TADORU_TEST_SIGNING_PACE=1`. The disk keeps milliseconds, and a wait that it gives back has to be
    /// the same, so a short one has whole seconds.
    pub(super) fn of(length: Duration) -> Duration {
        match std::env::var("TADORU_TEST_SIGNING_PACE").is_ok_and(|value| value == "1") {
            true => Duration::from_secs(length.as_secs().div_ceil(TIMES).max(SHORTEST)),
            false => length,
        }
    }
}

/// A build without the pace: each wait has its own length.
#[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
mod hooks {
    use std::time::Duration;

    /// How long a wait of `length` is: `length` itself.
    #[inline(always)]
    pub(super) const fn of(length: Duration) -> Duration {
        length
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use std::process::Command;
    use std::time::Duration;

    use crate::Lengths;

    pub(crate) const WORD: &str = "TADORU_TEST_SIGNING_PACE";
    const NAME: &str = "pace::tests::the_word_1_alone_makes_each_wait_short";

    /// Run the test `name` of this program again in a process of its own that has `word`.
    pub(crate) fn again(name: &str, word: &str) {
        let run = Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact"])
            .env(WORD, word)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success(), "{word:?}: {said}");
        assert!(said.contains("1 passed"), "{word:?}: {said}");
    }

    fn all() -> [u64; 8] {
        let of = Lengths::default();
        let day = Duration::from_secs(24 * 60 * 60);
        [
            of.dnskey,
            of.signature,
            of.ds,
            of.ds_unread,
            of.stale,
            of.ds_after(Some(5), false),
            super::of(day),
            super::of(day / 24),
        ]
        .map(|length| length.as_secs())
    }

    /// The test runs itself again in a process of its own for each word, because the word is of the whole
    /// process.
    /// Breaks: any word makes the waits short. A length of `Lengths` keeps its days. The hour of the wait
    /// for the DNSKEY set is cut off. A wait of an hour has no shortest length.
    #[test]
    fn the_word_1_alone_makes_each_wait_short() {
        const DAY: u64 = 86_400;
        match std::env::var(WORD).as_deref() {
            Ok("1") => assert_eq!(all(), [31, 70, 70, 100, 30, 70, 10, 2]),
            _ => assert_eq!(
                all(),
                [
                    3 * DAY + 3_600,
                    7 * DAY,
                    7 * DAY,
                    10 * DAY,
                    3 * DAY,
                    7 * DAY,
                    DAY,
                    3_600
                ]
            ),
        }
        if std::env::var_os(WORD).is_some() {
            return;
        }
        for word in ["1", "0", "yes", ""] {
            again(NAME, word);
        }
    }
}
