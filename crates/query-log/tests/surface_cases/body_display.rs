//! S-4: a body has no text of its own, so no log line writes its answer.

pub fn text(body: &query_log::PageBody) -> String {
    format!("{body}")
}
