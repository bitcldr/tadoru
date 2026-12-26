//! Small helpers for the files of the server, which more than one crate needs: a write that no
//! reader sees half of, a sync that reaches the storage, the line where a TOML file stopped
//! reading, a TOML date as a moment, and the error of a file that does not read or write.
//!
//! The crate depends on no crate of the workspace, so a crate that only needs these helpers, such
//! as `acme`, does not build the configuration and the stores.

pub mod atomic;
pub mod file_error;
pub mod moment;
#[cfg(unix)]
pub mod sync;
pub mod toml_line;
