//! S-1: the raw reads of the log are no way in from outside the crate.

pub fn reads(reads: &query_log::reads::Reads) -> usize {
    std::mem::size_of_val(reads)
}
