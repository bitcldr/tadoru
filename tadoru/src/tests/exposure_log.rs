//! The warnings of a list that lets in more of the internet than an operator likely meant, through
//! the commit of a start and of each revision.

use super::*;

/// A start whose listener is at a global address warns for each private range of the default
/// list, and a revision that keeps the lists warns again, as the lines of the default of
/// `query_from` do. A revision that narrows the list to global ranges says nothing, and a revision
/// that puts the whole internet in `rate_bypass` warns for it. Each line carries the revision that
/// it runs.
///
/// Breaks it: drop the call of `exposure::note` from the commit, call it only at the first commit
/// of a start, or log only where the lists changed.
#[test]
fn a_revision_that_keeps_the_lists_warns_again() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let kept = aname::testing::Kept::default();
    let revision = |revision: u64, node: &str| {
        config::Snapshot::new(
            revision,
            zone_reach::tests::node(&format!("listen = [\"1.2.3.4:53\"]\n{node}")),
            config::Server::default(),
            config::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
    };
    let lines = |reload: &Reload, snapshot: &config::Snapshot| {
        let before = kept.text().len();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::INFO), || {
            reload.commit(snapshot);
        });
        kept.text()[before..]
            .lines()
            .filter(|line| line.contains("is a global address") || line.contains("rate_bypass"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let private = |lines: &[String], revision: u64| {
        let ranges = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        ];
        lines.len() == ranges.len()
            && lines.iter().zip(ranges).all(|(line, range)| {
                line.contains("WARN")
                    && line.contains(&format!("revision={revision}"))
                    && line.contains(&format!("allow_recursion allows {range}, which"))
            })
    };

    let reload = test_reload(&runtime, dir.path());
    let start = lines(&reload, &revision(1, ""));
    assert!(private(&start, 1), "{start:?}");
    let kept_lists = lines(&reload, &revision(2, ""));
    assert!(private(&kept_lists, 2), "{kept_lists:?}");

    let narrow = "allow_recursion = [\"11.0.0.0/8\"]\n";
    assert_eq!(
        lines(&reload, &revision(3, narrow)),
        [""; 0],
        "global ranges"
    );
    let open = lines(
        &reload,
        &revision(4, &format!("{narrow}rate_bypass = [\"::/0\"]\n")),
    );
    assert_eq!(open.len(), 1, "{open:?}");
    assert!(
        open[0].contains("WARN")
            && open[0].contains("revision=4")
            && open[0].contains("rate_bypass holds every public IPv6 address"),
        "{open:?}"
    );
    drop(reload);
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
}
