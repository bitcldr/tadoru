//! The hook of the check of a generation: what a dry run hands it, and that a save never calls it.

use super::tests::*;
use super::*;

/// The hook of `with_check` sees the snapshot that `judge` gives, and a save never calls it.
/// The first two steps of a save write nothing: no row, no revision, no generation, and the
/// pointer stays. A refusal of the hook reads as a
/// refusal of the preflight.
#[test]
fn a_check_hook_sees_the_judged_set_and_a_save_never_calls_it() {
    let (_dir, manager) = manager();
    let checked: Arc<Mutex<Vec<(u64, usize)>>> = Arc::new(Mutex::new(Vec::new()));
    let preflights = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (recorder, counter, refusing) = (
        Arc::clone(&checked),
        Arc::clone(&preflights),
        Arc::clone(&refuse),
    );
    let manager = manager
        .with_preflight(Box::new(move |_snapshot: &settings::Snapshot| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }))
        .with_check(Box::new(move |snapshot: &settings::Snapshot| {
            if let Ok(mut checked) = recorder.lock() {
                checked.push((snapshot.revision.value(), snapshot.server.max_retries()));
            }
            if refusing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(crate::MachineRefusal::Certificate(
                    crate::command::SettingRefusal::new(
                        "tls_certificate_file",
                        "the certificate does not read",
                    ),
                ));
            }
            Ok(())
        }));
    let set = |value: &str| Payload::Set {
        path: PathBuf::from("server.toml"),
        setting: "max_retries".into(),
        value: value.into(),
    };
    manager
        .submit(command("c1", set("4")), UnixSeconds::new(100))
        .unwrap();
    assert_eq!(
        preflights.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the save ran no preflight"
    );
    assert!(checked.lock().unwrap().is_empty(), "the save ran the check");

    let dry = command("c2", set("5"));
    let judged = {
        let held = manager.hold_applying().unwrap();
        let locked = held.locked();
        let current = manager.generations.current().unwrap();
        assert_eq!(current, Some(Revision::new(1)));
        let mut next = locked.next_set(&dry, current, 200, None).unwrap();
        let judged = locked
            .judge(&dry, Revision::new(2), current, &mut next, 200, Run::Dry)
            .unwrap();
        manager.check_judged(&judged).unwrap();
        judged
    };
    assert_eq!(*checked.lock().unwrap(), vec![(2, 5)]);
    assert_eq!(judged.snapshot.revision, 2);
    assert_eq!(judged.snapshot.server.max_retries(), 5);
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(1))
    );
    assert!(
        !manager.generations.directory(Revision::new(2)).exists(),
        "it staged"
    );
    assert!(
        manager.control.get(&id("c2")).unwrap().is_none(),
        "it recorded"
    );
    assert!(running(&manager, "server.toml").contains("max_retries = 4"));
    assert_eq!(preflights.load(std::sync::atomic::Ordering::SeqCst), 1);

    refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    let error = manager
        .check_judged(&judged)
        .expect_err("the check refused");
    match error {
        CommandError::Invalid(error) => {
            let text = error.to_string();
            assert!(
                text.contains("node.toml, setting tls_certificate_file: "),
                "{text}"
            );
            assert!(text.contains("the certificate does not read"), "{text}");
        }
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
    // The next revision is still 2: the steps took no number.
    let applied = manager
        .submit(command("c3", set("6")), UnixSeconds::new(300))
        .unwrap();
    assert_eq!(applied.revision, 2);
}
