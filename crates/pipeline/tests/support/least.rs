//! The least of many counts of one piece of work, for the tests that hold a count of `dhat` to an
//! exact number.
//!
//! `dhat` counts the blocks of every thread of the test binary. The harness runs a test on a thread
//! of its own, and its main thread makes a few blocks just after it starts that thread: it notes
//! the test that runs, then it waits. On a busy machine these blocks can fall into a count. Such a
//! block can only add to a count, and a block that the work itself makes is in every count, the
//! least too. So the least of many counts is the count of the work.

/// How many times a test counts: far more than the blocks that the harness makes, so most counts
/// hold the work alone. A test of many questions stays under the 1,000 a minute that the default
/// limits let one client ask.
const ROUNDS: usize = 50;

/// The least of 50 counts. A count can be a tuple or an array: the harness reaches few of them, so
/// the least is one that it did not reach.
pub fn least<T: Ord>(count: impl FnMut() -> T) -> T {
    std::iter::repeat_with(count)
        .take(ROUNDS)
        .min()
        .expect("a count")
}
