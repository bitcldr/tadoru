//! S-5: a chunk of the rows that wait is no way in from outside the crate.

use query_log::flow::Chunk;

pub fn chunk(chunk: &Chunk) -> usize {
    std::mem::size_of_val(chunk)
}
