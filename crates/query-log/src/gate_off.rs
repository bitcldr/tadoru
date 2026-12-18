//! Outside the tests, and outside the feature `test-support` in a build with debug assertions, a
//! gate does nothing.

/// Where a gate holds the start of the log, in a build that has none.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Point {
    Settle,
    BeforeReady,
    AfterRecord,
    RedactionWrite,
}

pub(crate) fn reach(_: Point, _: &std::path::Path) {}
