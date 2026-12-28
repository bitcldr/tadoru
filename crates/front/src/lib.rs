//! The front of the server: the listeners with their certificates and secrets, the update check,
//! and the glue of ACME. The modules moved in from the binary, which keeps the start, the stop, the
//! commands and the log. Only the binary can name this crate, and each event here names a target
//! under `tadoru::`, the path that its module had in the binary.

pub mod certificates;
pub mod dns01_wait;
#[cfg(test)]
mod free_lock;
pub mod listeners;
pub mod outbound_ways;
pub mod release_check;
pub mod renewal;
pub mod secrets;
mod self_signed;
pub mod sign_in;
pub mod transfer_identity;

// The two helpers that the tasks share with the binary: the words of a task that ended, and the
// time now.
use tasks::{ended, unix_time};
