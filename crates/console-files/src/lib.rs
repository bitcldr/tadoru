//! The files of the web console, as one pinned release (ADR-090).
//!
//! `check.rs` reads the pin, checks each file against it, holds the bounds and writes the content
//! security policy. `walk.rs` walks the unpacked console and writes `files.rs`. `build.rs` runs
//! both through `#[path]`, so the tests here test the code that the build runs
//! (`docs/10-web-console/01-console-listener.md`). The library compiles them only for its tests,
//! so it opens no file. `fetch.rs` tests `scripts/fetch-console.sh`, and reads the pin that it
//! writes with `check.rs`. `files.rs` holds `Files`, the table that the server reads, and the
//! rules of a path of a request.

#[cfg(test)]
mod check;
#[cfg(test)]
mod fetch;
mod files;
#[cfg(test)]
mod walk;

pub use files::{File, Files, Lookup};

/// The table that `build.rs` wrote: `POLICY`, and `FILES` as one `File` per file, sorted by path.
/// `Files::embedded` reads it.
#[cfg(feature = "embed")]
mod embedded {
    include!(concat!(env!("OUT_DIR"), "/files.rs"));
}
