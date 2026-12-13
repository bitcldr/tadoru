//! S-4b: a chunk does not turn into its bytes, which would let them outlive its share.

pub fn bytes(chunk: query_log::BodyChunk) -> Vec<u8> {
    chunk.into()
}
