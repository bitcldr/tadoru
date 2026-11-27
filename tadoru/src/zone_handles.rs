//! The handles of the zone routes of the API, each made in one place with the end of the task or
//! of the query path that writes what it reads, so a test holds the wiring.

use std::sync::Arc;

use pipeline::DnsService;

/// The two read-only handles of the zone routes of the API: the stub routes that the query path has
/// in force, and where each ANAME owner stands.
pub(crate) type ZoneHandles = (
    api::Published<zone::StubsInForce>,
    api::Published<tadoru_core::AnameReport>,
);

/// The handles of the zone routes of the API over what `service` publishes with each policy that
/// it puts in force, and `anames`, the reading end of [`aname_handles`].
/// Built in one place, so a test holds the wiring.
/// Review found that nothing held it.
pub(crate) fn zone_handles(
    service: &DnsService,
    anames: api::Published<tadoru_core::AnameReport>,
) -> ZoneHandles {
    (api::Published::new(service.stubs_in_force()), anames)
}

/// The two ends of the report of the ANAME owners, made together from one pointer: the one that
/// `aname::watch` writes, and the read-only one of the API. So the task and the route cannot be
/// handed two pointers. Review found a test that wrote the pointer of the route itself.
pub(crate) fn aname_handles() -> (
    Arc<arc_swap::ArcSwap<tadoru_core::AnameReport>>,
    api::Published<tadoru_core::AnameReport>,
) {
    let report: Arc<arc_swap::ArcSwap<tadoru_core::AnameReport>> = Arc::default();
    let read = api::Published::new(Arc::clone(&report));
    (report, read)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The handles of the zone routes read what the query path puts in force and what the
    /// flattening task publishes, through the same pointers: a stub route that a reload builds, and
    /// a report that the task stores.
    #[test]
    fn the_zone_handles_read_what_the_query_path_and_the_task_publish() {
        let (anames, read) = aname_handles();
        let service = DnsService::new();
        let (stubs, read) = zone_handles(&service, read);
        service.reload(tadoru_core::Revision::new(5), service.settings());
        assert_eq!(stubs.load().revision, 5);
        anames.store(Arc::new(tadoru_core::AnameReport {
            revision: tadoru_core::Revision::new(5),
            ..tadoru_core::AnameReport::default()
        }));
        assert_eq!(read.load().revision, 5);
    }
}
