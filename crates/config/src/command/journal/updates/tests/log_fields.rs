//! The fields of the log events of the applier, as the JSON form of the log writes them. A revision
//! is a number in each event, so a reader of the JSON log compares it as a number.

use super::*;

/// The events at `INFO` and above that `run` logs on this thread, each one line of the JSON form.
fn json_lines(run: impl FnOnce()) -> Vec<serde_json::Value> {
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    // A second dispatcher for the whole binary, so a callsite that another thread meets first
    // still reads as wanted here (`crate::testing::capture` says why).
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(kept.clone())
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    let text = String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// The event of a checkpoint that the tick made writes the revision of the checkpoint as a JSON
/// number, the number of the revision that the checkpoint made. Break: the field written with
/// `%`, which writes it as text.
#[test]
fn the_event_of_a_checkpoint_writes_the_revision_as_a_number() {
    let (_dir, manager, live) = serving();
    crate::set_checkpoint_limits_for_tests(&manager, 1, u64::MAX);
    for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
        manager
            .zones()
            .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
            .unwrap();
    }
    let mut ran = None;
    let lines = json_lines(|| {
        ran = manager.zones().run_one_due_checkpoint(
            UnixSeconds::new(300),
            std::time::Instant::now(),
            false,
        );
    });
    assert!(
        matches!(&ran, Some((zone, Ok(crate::command::Checkpointed::Made(_)))) if *zone == example_test()),
        "{ran:?}"
    );
    let event = lines
        .iter()
        .find(|line| line["fields"]["message"] == "checkpointed the zone")
        .unwrap_or_else(|| panic!("no event of the checkpoint: {lines:?}"));
    let revision = &event["fields"]["revision"];
    assert!(revision.is_u64(), "{event}");
    assert_eq!(revision.as_u64().unwrap(), live.load().revision, "{event}");
}
