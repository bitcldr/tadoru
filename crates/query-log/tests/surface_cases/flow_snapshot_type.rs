//! S-5: the snapshot of a flow, with the rows that wait, is no way in from outside the crate.

use query_log::flow::Snapshot;

pub fn snapshot(snapshot: &Snapshot) -> usize {
    std::mem::size_of_val(snapshot)
}
