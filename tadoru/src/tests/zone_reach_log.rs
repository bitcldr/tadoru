//! The two counts of the zones that take the default of `query_from` before a revision: the one of
//! the log, by the settings that ran, and the one of the answers, by the revision before.

use super::*;

/// A revision whose `[zones]` writes the default list, then one that takes it out: the commit
/// logs no info line for the second, because the settings that ran held the default list, and the
/// answer of the same pair gives `zone_reach_default`, because the revision before wrote the
/// setting and so counted no zone. That is the one case where the two counts differ. Breaks: count
/// the log by the written flag, which logs the line, or the answer by the list in force, which
/// gives no entry.
#[test]
fn a_written_default_list_taken_out_logs_no_line_and_answers_the_entry() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let kept = aname::testing::Kept::default();
    let node = zone_reach::tests::node("");
    let zones = Arc::new(zone_reach::tests::zones(None));
    let revision = |revision: u64, server: &str| {
        let raw: settings::raw::Server = toml::from_str(server).unwrap();
        settings::Snapshot::new(
            Revision::new(revision),
            node.clone(),
            settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap(),
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::clone(&zones),
        )
    };
    let infos = |reload: &Reload, snapshot: &settings::Snapshot| {
        let before = kept.text().len();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::INFO), || {
            reload.commit(snapshot);
        });
        kept.text()[before..]
            .lines()
            .filter(|line| line.contains("INFO") && line.contains("query_from is not set"))
            .count()
    };
    let written = "[zones]\nquery_from = [\"127.0.0.0/8\", \"::1\", \"10.0.0.0/8\", \
                   \"172.16.0.0/12\", \"192.168.0.0/16\", \"169.254.0.0/16\", \"fe80::/10\", \
                   \"fc00::/7\"]\n";
    let reload = test_reload(&runtime, dir.path());
    let first = revision(1, written);
    assert_eq!(
        infos(&reload, &first),
        0,
        "the written list: no zone takes the default"
    );
    let second = revision(2, "");
    assert_eq!(
        infos(&reload, &second),
        0,
        "the log counts by the list in force"
    );
    let entries = settings::zone_reach::reach_warnings(Some(&first), &second);
    assert_eq!(
        entries.iter().map(|entry| entry.code).collect::<Vec<_>>(),
        [settings::revision_warnings::WarningCode::ZoneReachDefault],
        "the answer counts by the revision before"
    );
    drop(reload);
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
}
