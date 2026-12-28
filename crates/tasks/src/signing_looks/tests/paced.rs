//! The waits of the task in a process with the pace of a test, where a day is 10 seconds. The pace is of the
//! whole process, so each test runs itself again in one of its own.

use super::super::steps::{Steps, Work};
use super::*;

const WORD: &str = "TADORU_TEST_SIGNING_PACE";

/// Whether this process has the pace. Where it has none, the test `name` of this module passes in a process
/// that has it.
fn is_paced(name: &str) -> bool {
    if std::env::var_os(WORD).is_some() {
        return true;
    }
    let run = std::process::Command::new(std::env::current_exe().unwrap())
        .args([&format!("signing_looks::tests::paced::{name}"), "--exact"])
        .env(WORD, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success() && said.contains("1 passed"), "{said}");
    false
}

/// The next look at the parent of a held name comes after 2 seconds and not after an hour, and after an end
/// that failed it comes after 10 seconds and not after a day.
/// Breaks: the time between two such looks keeps its hour. It is 2 seconds after each look.
#[tokio::test(start_paused = true)]
async fn a_held_name_gets_its_next_look_soon() {
    if !is_paced("a_held_name_gets_its_next_look_soon") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = host.clock(dir.path());
    let file = csk();
    let network = Net::new(&file, &[(1, Shows::Keys)]);
    network.parent.lock().unwrap()[0].ds = names_key(&file);
    let store = Disk::new(None);
    store.held_names.lock().unwrap().push(held_name());
    let report = Arc::new(ArcSwap::<SigningLooks>::default());
    let looking = started(network, Arc::clone(&store), clock, report);
    let ends = || store.ends.lock().unwrap().len();
    // The first look comes after 2 seconds, and a read of the names each 2 seconds.
    pass(&host, Duration::from_secs(21)).await;
    let often = ends();
    assert!((5..=10).contains(&often), "{often}");
    store.fails_end.store(true, Ordering::SeqCst);
    pass(&host, Duration::from_secs(41)).await;
    let seldom = ends() - often;
    assert!((3..=5).contains(&seldom), "{seldom}");
    looking.stop().await;
}

/// A server that no parent names any more leaves the list after 70 seconds and not after 7 days, and so does
/// the mark of a list that lost one.
/// Breaks: the wait of the list keeps its days. The list drops the server at once.
#[tokio::test]
async fn a_server_that_no_parent_names_leaves_the_list_soon() {
    if !is_paced("a_server_that_no_parent_names_leaves_the_list_soon") {
        return;
    }
    for (proved, goes) in [(69, false), (70, true)] {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new();
        let clock = host.clock(dir.path());
        let network = Net::new(&csk(), &[(1, Shows::Keys)]);
        let wait = running(Duration::from_secs(proved));
        let mut old = held(csk());
        old.servers = vec![SigningServer {
            apex: b"\x07example\x04test\x00".to_vec(),
            server: at(9),
            wait,
        }];
        old.lost = Some(wait);
        let store = Disk::new(Some(old));
        look_once(&network, &store, &host, &clock, Duration::ZERO).await;
        let wrote = store.wrote();
        assert_eq!(
            wrote.contains(&Wrote::Server(at(9), None)),
            goes,
            "{wrote:?}"
        );
        assert_eq!(wrote.contains(&Wrote::Lost(None)), goes, "{wrote:?}");
    }
}

/// The step that fails again waits for seconds before its next try, and for 10 of them at most.
/// Breaks: the wait keeps its hours. A step that failed has no wait.
#[tokio::test(start_paused = true)]
async fn a_step_that_fails_again_is_tried_soon() {
    if !is_paced("a_step_that_fails_again_is_tried_soon") {
        return;
    }
    const SECOND: Duration = Duration::from_secs(1);
    let (store, (writes, _written)) = (Disk::new(Some(held(csk()))), mpsc::channel(1));
    let (zone, file) = (ZoneId::new("example-test").unwrap(), csk().identity());
    let mut steps = Steps::default();
    let (begun, mut tries) = (Instant::now(), Vec::new());
    // A look that comes each second.
    while begun.elapsed() < Duration::from_secs(60) {
        let failed = NotRolled::LookAgain(String::from("the test"));
        store.rollover.lock().unwrap().gives = [Err(failed)].into();
        steps.add(Work::Start(zone.clone(), file));
        steps.begin(&store, &writes);
        if tokio::time::timeout(SECOND / 2, steps.ended())
            .await
            .is_ok()
        {
            tries.push(begun.elapsed());
        }
        tokio::time::sleep(SECOND).await;
    }
    let gaps: Vec<u64> = (tries.windows(2))
        .map(|two| (two[1] - two[0]).as_secs())
        .collect();
    assert_eq!(gaps[0], 1, "{gaps:?}");
    // One look each second or, where it waits for nothing, each second and a half.
    assert!(
        gaps[1..].iter().all(|gap| (2..=11).contains(gap)),
        "{gaps:?}"
    );
    assert!(
        gaps[1] <= 4 && gaps.iter().any(|gap| *gap >= 10),
        "{gaps:?}"
    );
}
