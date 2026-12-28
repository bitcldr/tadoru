//! The waits of the task in a process with the pace of a test, where a day is 10 seconds. The pace is of the
//! whole process, so each test runs itself again in one of its own.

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
