//! The handles of the zone routes of the API, each made in one place with the end of the task or
//! of the query path that writes what it reads, so a test holds the wiring.

use std::sync::Arc;

use pipeline::DnsService;
use tasks::{learned, secondary};

/// The handles of the zone routes of the API: the stub routes that the query path has in force,
/// where each ANAME owner stands, the refresh on demand of the stubs that learn, and the one of the
/// secondaries.
pub(crate) type ZoneHandles = (
    api::Published<zone::StubsInForce>,
    api::Published<tadoru_core::AnameReport>,
    api::StubRefresh,
    api::CopyRefresh,
);

/// The handles of the zone routes of the API over what `service` publishes with each policy that
/// it puts in force, `anames`, the reading end of [`aname_handles`], `refresh`, the API's end of
/// [`refresh_handles`], and a clone of `copies`, the API's end of [`copy_handles`].
/// Built in one place, so a test holds the wiring.
/// Review found that nothing held it.
pub(crate) fn zone_handles(
    service: &DnsService,
    anames: api::Published<tadoru_core::AnameReport>,
    refresh: api::StubRefresh,
    copies: &api::CopyRefresh,
) -> ZoneHandles {
    (
        api::Published::new(service.stubs_in_force()),
        anames,
        refresh,
        copies.clone(),
    )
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

/// The two ends of the refresh on demand, made together from one channel and one pointer: the
/// API's, which asks and reads the report, and the task's, which answers and stores it.
pub(crate) fn refresh_handles() -> (api::StubRefresh, learned::Asks) {
    let (sender, receiver) = tokio::sync::mpsc::channel(learned::ASKS);
    let tries: Arc<arc_swap::ArcSwap<zone::StubTries>> = Arc::default();
    let read = api::Published::new(Arc::clone(&tries));
    (
        api::StubRefresh::new(sender, read),
        learned::Asks::new(receiver, tries),
    )
}

/// The two ends of the refresh on demand of the secondaries, made together from one channel and
/// one pointer: the API's, which asks and reads the report, and the task's, which answers and
/// stores it. So the route cannot read a report that no task stores, or send to a channel that no
/// task reads.
pub(crate) fn copy_handles() -> (api::CopyRefresh, secondary::Asks) {
    let (sender, receiver) = tokio::sync::mpsc::channel(learned::ASKS);
    let tries: Arc<arc_swap::ArcSwap<zone::copy::CopyTries>> = Arc::default();
    let read = api::Published::new(Arc::clone(&tries));
    (
        api::CopyRefresh::new(sender, read),
        secondary::Asks::new(receiver, tries, zone::REFRESH_FLOOR),
    )
}

/// The task's ends of the sync of the secondary catalog zones: the report that it stores, and the
/// queue of the releases that it reads.
pub(crate) type CatalogTaskEnds = (
    Arc<arc_swap::ArcSwap<zone::CatalogReports>>,
    tokio::sync::mpsc::Receiver<config::CatalogRelease>,
);

/// The two ends of the sync of the secondary catalog zones: the API's, which reads the report and
/// sends each release, and the refresh task's, which stores the report and answers each release.
/// The queue holds as many releases as the task keeps waiting, so a release past it is `busy` at
/// the route at once.
pub(crate) fn catalog_handles() -> (api::CatalogEnds, CatalogTaskEnds) {
    let reports: Arc<arc_swap::ArcSwap<zone::CatalogReports>> = Arc::default();
    let (sender, receiver) = tokio::sync::mpsc::channel(learned::ASKS);
    (
        api::CatalogEnds::new(api::Published::new(Arc::clone(&reports)), sender),
        (reports, receiver),
    )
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
        let (refresh, _asks) = refresh_handles();
        let (copies, _copy_asks) = copy_handles();
        let (stubs, read, _, _) = zone_handles(&service, read, refresh, &copies);
        service.reload(tadoru_core::Revision::new(5), service.settings());
        assert_eq!(stubs.load().revision, 5);
        anames.store(Arc::new(tadoru_core::AnameReport {
            revision: tadoru_core::Revision::new(5),
            ..tadoru_core::AnameReport::default()
        }));
        assert_eq!(read.load().revision, 5);
    }

    /// The two ends of the refresh on demand are one channel and one pointer: the report that the
    /// task stores reads through the API's end, and an ask through it reaches the task, which
    /// answers it. The primary of the stub is silent, so its first try runs or has failed at the
    /// ask, and either way the floor holds it. Break: give the task the end of another channel,
    /// and the ask answers `refresh-not-running`.
    #[tokio::test]
    async fn the_refresh_handles_reach_the_task_and_its_report() {
        let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let primary = silent.local_addr().unwrap();
        let (refresh, asks) = refresh_handles();
        let dir = tempfile::tempdir().unwrap();
        let live = Arc::new(settings::Live::starting());
        let wanted = [("corp", "corp.example", &[primary][..], true)];
        live.publish(learned::testing::revision(1, &wanted));
        let start = learned::Start::new(dir.path().to_path_buf(), Arc::default());
        learned::watch(DnsService::new(), &live, &start, asks, |_| {
            resolver::UpstreamClient::new()
        });
        let corp = learned::testing::corp();
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !refresh.tries().stubs.contains_key(&corp) && std::time::Instant::now() < end {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(refresh.tries().stubs.contains_key(&corp), "no report");
        let answered = refresh.ask(corp).await;
        assert!(
            matches!(
                answered,
                Ok(zone::RefreshAsked::Running { .. } | zone::RefreshAsked::InsideFloor { .. })
            ),
            "{answered:?}"
        );
    }
}
