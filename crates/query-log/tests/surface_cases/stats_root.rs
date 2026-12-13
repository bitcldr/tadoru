//! S-2: the raw stats and their view are no way in from outside the crate.

use query_log::{Stats, View};

pub fn stats(stats: &Stats, view: &View) -> usize {
    std::mem::size_of_val(stats) + std::mem::size_of_val(view)
}
