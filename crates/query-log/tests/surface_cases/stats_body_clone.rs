//! S-9: a body of the stats is never cloned, so its answer is never held twice.

pub fn twice(body: &query_log::TopBody) -> query_log::TopBody {
    <query_log::TopBody as Clone>::clone(body)
}
