//! Outside the tests, and outside the feature `test-support` in a build with debug assertions, a
//! gate does nothing.

/// Where a gate holds the writer, in a build that has none.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Point {
    Settle,
    BeforeOpen,
    BeforeReady,
    InStep,
    Commit,
    GiveBack,
    Redacted,
    ScrubChunk,
    Scrubbed,
    Reader,
    BeforeReset,
    BetweenRemovals,
    BeforeMarker,
    AfterRemovals,
    AfterRecord,
    AfterBounds,
    MoveOff,
    CopyCopied,
    CopyDropped,
    CopyRenamed,
    CopyIndexed,
    CopySequenced,
    ReadFirst,
    SetAside,
    AfterSetAside,
    RedactionWrite,
}

pub(crate) fn reach(_: Point, _: &std::path::Path) {}

/// No test gives the free space, so it comes from the file system.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the same shape as the gate of the tests, which gives a value"
)]
pub(crate) fn reported(_: &std::path::Path) -> Option<std::io::Result<u64>> {
    None
}
