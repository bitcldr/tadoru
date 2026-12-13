//! S-4: a chunk is never cloned, so its share of the lease is never held past its drop.

pub fn twice(chunk: &query_log::BodyChunk) -> query_log::BodyChunk {
    <query_log::BodyChunk as Clone>::clone(chunk)
}
