//! The files of the web console, as one pinned release (ADR-090).
//!
//! `check.rs` reads the pin, checks each file against it, holds the bounds and writes the content
//! security policy. The build will run it through `#[path]`, so the tests here test the code that
//! the build runs (`docs/10-web-console/01-console-listener.md`). `fetch.rs` tests
//! `scripts/fetch-console.sh`, and reads the pin that it writes with `check.rs`.

#[cfg(test)]
mod check;
#[cfg(test)]
mod fetch;
