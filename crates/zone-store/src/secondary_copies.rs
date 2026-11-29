//! The files of the copy of a secondary zone in `STATE_ROOT/zones/<zone-id>/`.
//!
//! Each file of the state root opens through the held directories of [`place`]: no link is
//! followed, nothing waits on a named pipe, and only a regular file is read.

// The files of a secondary, which come in the next step, are the callers of these primitives.
#[cfg_attr(not(test), allow(dead_code))]
mod place;

pub use place::PlaceError;
