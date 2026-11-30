//! The front of the server: the listeners with their certificates and secrets, the update check,
//! and the glue of ACME. The modules move in from the binary, which keeps the start, the stop, the
//! commands and the log. Only the binary can name this crate, and each event here names a target
//! under `tadoru::`, the path that its module had in the binary.

pub mod dns01_wait;
pub mod release_check;
