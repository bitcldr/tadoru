//! The files of the web console, as one pinned release (ADR-090).
//!
//! `check.rs` reads the pin, checks each file against it, holds the bounds and writes the content
//! security policy. `walk.rs` walks the unpacked console and writes `files.rs`. `build.rs` runs
//! both through `#[path]`, so the tests here test the code that the build runs
//! (`docs/10-web-console/01-console-listener.md`). The library compiles them only for its tests,
//! so it opens no file. `fetch.rs` tests `scripts/fetch-console.sh`, and reads the pin that it
//! writes with `check.rs`.

#[cfg(test)]
mod check;
#[cfg(test)]
mod fetch;
#[cfg(test)]
mod walk;

/// The table that `build.rs` wrote: `POLICY`, and `FILES` as rows of the path, the body, the type
/// and the tag, sorted by path. Part three reads it.
#[cfg(feature = "embed")]
#[allow(dead_code)]
mod embedded {
    include!(concat!(env!("OUT_DIR"), "/files.rs"));
}
