//! Test 9 of the catalog zones: the refusals that the log remembers. A catalog zone of 10,000
//! refused names gives one log line for each plan, and a plan that refuses nothing new gives none.
//! Each test names its planted break.

use std::time::Duration;

use config::Payload;

use crate::aname::testing::Kept;

use super::fixture::{Synced, catalog_meta, nowhere, syncing};

const X: &str = "x.catalog.test";
const LINE: &str = "a catalog zone lists zones that this server refuses";

/// `count` members outside the scope of the catalog zone, of the series `series`.
fn outside(series: &str, count: usize) -> Vec<(String, String)> {
    (0..count)
        .map(|at| {
            (
                format!("{series}{at}"),
                format!("n{at}.{series}.outside.example"),
            )
        })
        .collect()
}

/// The lines of the refusals in `text`.
fn lines(text: &str) -> Vec<&str> {
    text.lines().filter(|line| line.contains(LINE)).collect()
}

/// A revision that changes no catalog zone, which plans every catalog zone again.
fn revise(server: &Synced, name: &str) {
    server.running.revise(
        name,
        Payload::CreateFile {
            path: super::super::meta_path(&format!("{name}.test")),
            content: format!(
                "name = \"{name}.test\"\nkind = \"secondary\"\nprimaries = [\"{}\"]\n",
                nowhere()
            ),
        },
    );
}

/// Wait until `kept` holds `count` lines of the refusals.
async fn logged(server: &Synced, kept: &Kept, count: usize) {
    server
        .until(&format!("{count} lines"), Duration::from_secs(60), |_| {
            lines(&kept.text()).len() >= count
        })
        .await;
    server.settle().await;
}

/// A catalog zone of 10,000 names outside its scope: two plans at its serial give two lines, each
/// with the count of the reason and 8 names. The control: 5 refused names planned twice at one
/// serial give one line, and a new serial gives one more. Breaks: (a) one line for each name; (b)
/// the set of the log not emptied at a new serial.
#[tokio::test(start_paused = true)]
async fn refused_names_give_one_line_for_each_plan() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
    let server = syncing(&[(X, catalog_meta(X, nowhere(), ""))], true);
    server.settle().await;
    server.load(X, 1, &outside("o", 10_000));
    logged(&server, &kept, 1).await;
    revise(&server, "again");
    logged(&server, &kept, 2).await;
    let text = kept.text();
    let found = lines(&text);
    assert_eq!(found.len(), 2, "{found:?}");
    for line in found {
        assert!(line.contains("out-of-scope=10000"), "{line}");
        assert_eq!(line.matches("(out-of-scope)").count(), 8, "{line}");
    }

    let control = Kept::default();
    drop(_log);
    let _log = tracing::subscriber::set_default(control.subscriber(tracing::Level::INFO));
    server.load(X, 2, &outside("c", 5));
    logged(&server, &control, 1).await;
    let rounds = server.rounds();
    revise(&server, "once");
    server
        .until(
            "the round of the revision",
            Duration::from_secs(60),
            |server| server.rounds() > rounds,
        )
        .await;
    server.settle().await;
    assert_eq!(
        lines(&control.text()).len(),
        1,
        "nothing new at the same serial"
    );
    server.load(X, 3, &outside("c", 5));
    logged(&server, &control, 2).await;
}
