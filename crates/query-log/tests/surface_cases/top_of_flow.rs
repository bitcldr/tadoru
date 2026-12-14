//! S-8: a top list never leaves a flow as its raw answer: its read gives a body.

use query_log::flow::Flow;
use query_log::{RankedTop, Rounded, StatsError, Top};

pub fn top(flow: &Flow) -> Result<Rounded<RankedTop>, StatsError> {
    let top: Rounded<RankedTop> = flow.top(Top::Domains, 0, 1, 10)?;
    Ok(top)
}
