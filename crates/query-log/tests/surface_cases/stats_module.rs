//! S-2: the module of the raw stats is no way in from outside the crate.

pub fn stats(stats: &query_log::stats::Stats) -> usize {
    std::mem::size_of_val(stats)
}
