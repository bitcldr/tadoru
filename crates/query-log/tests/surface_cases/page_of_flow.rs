//! S-3: a page of rows never leaves a flow: its read gives a body, not a `Page`.

pub fn page(flow: &query_log::flow::Flow, ask: &query_log::Ask<'_>) -> query_log::Page {
    match flow.page(ask) {
        Ok(page) => page,
        Err(error) => panic!("{error}"),
    }
}
