//! S-4: a chunk does not deref to its bytes.

pub fn bytes(chunk: &query_log::BodyChunk) -> usize {
    let bytes: &[u8] = &**chunk;
    bytes.len()
}
