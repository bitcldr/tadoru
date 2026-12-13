//! S-9: a body of the stats has no text but its sizes, so no name leaves it as text.

pub fn text(body: &query_log::BlockedBody) -> String {
    format!("{body}")
}
