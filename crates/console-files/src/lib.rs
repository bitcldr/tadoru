//! The files of the web console, as one pinned release (ADR-090).
//!
//! `check.rs` reads the pin, and checks the names and the types of its files. Part one B adds the
//! match of the files with the pin, the bounds of the directory (4096 files and 64 MiB) and the
//! content security policy. The build will run it through `#[path]`, so the tests here test the
//! code that the build runs (`docs/10-web-console/01-console-listener.md`).

#[cfg(test)]
mod check;
