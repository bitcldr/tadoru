//! S-4: a chunk has no text of its own, so no log line writes its bytes.

pub fn text(chunk: &query_log::BodyChunk) -> String {
    format!("{chunk}")
}
