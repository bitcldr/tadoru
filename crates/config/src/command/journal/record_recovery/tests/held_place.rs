//! The read of the journal of a zone of a change of records at a start, through the held open.

use super::*;
use crate::command::journal::updates::tests::held_reads::{
    PLACES, put_at, within_deadline, words_at,
};

/// What the start reads of a zone of a change of records syncs and reads its journal held: a pipe,
/// a link or a socket at the journal is a journal that does not read, in the words of the place
/// and its way out, and the read does not wait on the pipe. The control: the journal back in its
/// place reads.
/// Break run: `read_synced` opens the journal by its path, and the pipe waits past the deadline.
#[test]
fn the_start_reads_a_zone_of_a_change_of_records_held() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(update("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    let sent = submission("example-test", "k1", None, "op");
    assert!(landed(&answer(&manager, &sent, 200)));
    drop(manager);
    let path = journal(&dir);
    let bytes = std::fs::read(&path).unwrap();
    let dir = Arc::new(dir);
    let read = |dir: &Arc<tempfile::TempDir>| {
        let at = Arc::clone(dir);
        within_deadline("the read of the start", move || {
            let manager = super::reopened(&at);
            let running = manager.running_record().unwrap();
            match manager.read_zone(&id(), &running, None) {
                super::super::reading::Reading::Unread { why, .. } => Err(why),
                super::super::reading::Reading::Read { .. } => Ok(()),
                _ => Err("another reading".to_owned()),
            }
        })
    };
    for place in PLACES {
        let _socket = put_at(&path, place, &bytes);
        assert_eq!(
            read(&dir),
            Err(format!(
                "the journal does not read: {}",
                words_at(&path, place)
            )),
            "{place:?}"
        );
    }
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(read(&dir), Ok(()));
}
