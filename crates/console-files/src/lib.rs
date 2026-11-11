//! The files of the web console, as `just build-console` built them in `console/out/` (ADR-351).
//!
//! `check.rs` holds the rules of a name, the bounds, the table of types, the files that every
//! console has, the digest of the set and the content security policy. `walk.rs` walks the built
//! console and writes `files.rs`. `build.rs` runs both through `#[path]`, so the tests here test
//! the code that the build runs (`docs/10-web-console/01-console-listener.md`). The library
//! compiles them only for its tests, so it opens no file. `files.rs` holds `Files`, the table that
//! the server reads, and the rules of a path of a request.

#[cfg(test)]
mod check;
mod files;
#[cfg(test)]
mod walk;

pub use files::{File, Files, Lookup};

/// The table that `build.rs` wrote: `POLICY`, `DIGEST`, and `FILES` as one `File` per file, sorted
/// by path. `Files::embedded` reads it.
#[cfg(feature = "embed")]
mod embedded {
    include!(concat!(env!("OUT_DIR"), "/files.rs"));
}
