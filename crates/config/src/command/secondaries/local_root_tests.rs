//! A local root through the manager: the switch that keeps the kind out of a revision, and the one
//! local root of a revision.

use tadoru_core::ChangeOrigin;

use crate::command::tests::{id, manager};
use crate::command::{Command, CommandError, ConfigManager, Payload};

const NOW: i64 = 1_791_374_400;
const LOCAL_ROOT: &str = "name = \".\"\nkind = \"local_root\"\n";

/// Submit the command `name` that writes `content` as the `zone.toml` of zone `zone`.
fn write(
    manager: &ConfigManager,
    name: &str,
    zone: &str,
    content: &str,
) -> Result<u64, CommandError> {
    let path = std::path::PathBuf::from(format!("zones/{zone}/zone.toml"));
    let command = Command {
        id: id(name),
        origin: ChangeOrigin::Filesystem,
        revision: None,
        payload: Payload::CreateFile {
            path,
            content: content.into(),
        },
    };
    manager.submit(command, NOW).map(|done| done.revision)
}

/// The refusal of the configuration in `answer`.
fn refusal(answer: Result<u64, CommandError>) -> crate::error::ConfigError {
    match answer {
        Err(CommandError::Invalid(error)) => error,
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// A manager that keeps the kind refused refuses a revision with a local root, naming `kind` of
/// its `zone.toml`, and writes nothing. The switch of the secondaries does not take it. With its
/// own switch on, the same revision is taken, and the set of zones of the revision holds no zone
/// at its id. Break: the refusal of the kind dropped from the judge of a revision.
#[test]
fn the_switch_keeps_a_local_root_out_of_a_revision() {
    let (_dir, manager) = manager();
    let before = manager.generations.current().unwrap();
    let refused = refusal(write(&manager, "add-root", "root", LOCAL_ROOT));
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
    assert!(
        refused.to_string().contains("zones/root/zone.toml")
            && refused.to_string().contains(
                "\"local_root\", a kind of zone that this build reads and does not serve yet. \
                 Delete the zone, and the walk asks the root servers"
            ),
        "{refused}"
    );
    assert_eq!(manager.generations.current().unwrap(), before);

    let manager = manager.with_secondaries().with_catalogs();
    let refused = refusal(write(&manager, "add-root-secondaries", "root", LOCAL_ROOT));
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
    assert_eq!(manager.generations.current().unwrap(), before);

    let manager = manager.with_local_roots();
    let revision = write(&manager, "add-root-on", "root", LOCAL_ROOT).expect("the kind is on");
    assert_ne!(Some(revision), before);
    let snapshot = manager.snapshot_of(revision).unwrap();
    let zones = snapshot.zones.clone().check().unwrap();
    assert!(zones.iter().all(|zone| zone.id().as_str() != "root"));
    assert!(zones.iter().all(|zone| !zone.apex().is_root()));
}

/// With the switch on, a revision that adds a second local root under another id is refused,
/// naming both ids, and the running revision stays. Break: the rule of one local root dropped
/// from the set.
#[test]
fn a_manager_refuses_a_second_local_root() {
    let (_dir, manager) = manager();
    let manager = manager.with_local_roots();
    let first = write(&manager, "add-root", "root", LOCAL_ROOT).expect("one local root");
    let refused = refusal(write(&manager, "add-second", "the-root", LOCAL_ROOT));
    assert_eq!(refused.setting.as_deref(), Some("kind"), "{refused}");
    assert!(
        refused.to_string().contains("zones/the-root/zone.toml")
            && refused
                .to_string()
                .contains("is \"local_root\" in zone the-root, and zone root is a local root too"),
        "{refused}"
    );
    assert_eq!(manager.generations.current().unwrap(), Some(first));
}
