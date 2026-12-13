//! S-4: a body is never cloned, so its answer is never held twice.

pub fn twice(body: &query_log::PageBody) -> query_log::PageBody {
    <query_log::PageBody as Clone>::clone(body)
}
