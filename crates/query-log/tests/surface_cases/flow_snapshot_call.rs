//! S-6: the snapshot of a flow is no method for a crate outside where the door of the benches is shut.

pub fn snapshot(flow: &query_log::flow::Flow) -> usize {
    std::mem::size_of_val(&flow.snapshot())
}
