//! The files that an older build kept in the state root, each store in a file of its own. This
//! build keeps all four as parts of `state.sqlite` and never opens them. These are the only
//! places that spell their names: a message, a test fixture or a check of the state root takes the
//! name from here, so a stale word in a message or a comment of another file is a failure of the
//! guard test `tests/older_names.rs`.
//!
//! The names of the entries of an archive under `parts/` are another thing: this build still
//! writes and reads them, and their constants stay where each part copies itself.

/// The accounts, the tokens and the sessions of an older build.
pub const AUTH: &str = "auth.sqlite";

/// The ledger of an older build.
pub const CONTROL: &str = "control.sqlite";

/// The serial witness of an older build.
pub const SERIALS: &str = "serials.sqlite";

/// The time each record last changed, of an older build.
pub const RECORD_TIMES: &str = "record_times.sqlite";

/// The four, in the order of the parts of the state file that replaced them.
pub const FILES: [&str; 4] = [AUTH, CONTROL, SERIALS, RECORD_TIMES];
