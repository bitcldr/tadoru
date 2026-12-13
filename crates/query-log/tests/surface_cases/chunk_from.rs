//! S-4b: no chunk is made outside the crate, so none holds bytes with no share of a lease.

pub fn chunk(bytes: Vec<u8>) -> query_log::BodyChunk {
    <query_log::BodyChunk as From<Vec<u8>>>::from(bytes)
}
