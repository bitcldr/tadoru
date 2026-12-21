//! The refusal under the lock of a try whose key is not the `primary_key` in force, or whose key
//! turn moved since it started: a copy taken unsigned, or under another key, never loads or moves
//! a deadline once a revision names a key, and nor does a try that a change of the key crossed.

use std::collections::BTreeMap;
use std::path::Path;

use super::*;

/// The secondary `copy.test` of a set whose `zone.toml` writes `more` after its primaries.
fn secondary(more: &str) -> settings::zones::SecondaryZone {
    let text =
        format!("name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.1\"]\n{more}");
    let mut parts = BTreeMap::new();
    settings::zones::collect(Path::new("zones/copy-test/zone.toml"), &text, &mut parts)
        .expect("a file of a zone");
    settings::zones::secondaries_in(
        Path::new(""),
        &parts,
        &settings::zone_defaults::ZoneDefaults::default(),
    )
    .expect("the secondaries")
    .remove(0)
}

/// The ask of a try that signed with `key`.
fn ask(key: Option<&str>) -> CopyAsk {
    CopyAsk {
        expire: None,
        generation: 1,
        holds: Box::new(|| AskHolds::Holds),
        key: key.map(|key| dns_proto::Name::from_text(key).expect("a name")),
        key_turn: 7,
        channel_turn: 0,
    }
}

/// The try of the key in force passes, with a key and with none. A try with no key under a revision
/// that names one, a try of another key, and a try of a key under a revision that names none are
/// each `KeyChanged`, with both keys in the words. Break: the lock compares no key.
#[test]
fn only_the_key_in_force_loads() {
    let keyed = secondary("primary_key = \"xfr.copy.test\"\n");
    let plain = secondary("");
    assert!(ask(Some("xfr.copy.test.")).key_refusal(&keyed, 7).is_ok());
    assert!(ask(None).key_refusal(&plain, 7).is_ok());
    for (tried, zone, words) in [
        (
            None,
            &keyed,
            "the try signed with none, and the key in force is xfr.copy.test",
        ),
        (
            Some("other.copy.test."),
            &keyed,
            "the try signed with other.copy.test, and the key in force is xfr.copy.test",
        ),
        (
            Some("xfr.copy.test."),
            &plain,
            "the try signed with xfr.copy.test, and the key in force is none",
        ),
    ] {
        let refused = ask(tried).key_refusal(zone, 7).expect_err("a refusal");
        assert!(
            matches!(refused, LoadRefused::KeyChanged { .. }),
            "{refused:?}"
        );
        assert!(refused.to_string().contains(words), "{refused}");
    }
}

/// A try of the key in force whose key turn moved since it started is `KeyChanged` too: a revision
/// changed the key to another and back, or turned the zone off and on, while the try ran. The
/// control: the same turn passes. Break: the lock compares no turn.
#[test]
fn a_try_that_a_turn_of_the_key_crossed_loads_nothing() {
    let keyed = secondary("primary_key = \"xfr.copy.test\"\n");
    assert!(ask(Some("xfr.copy.test.")).key_refusal(&keyed, 7).is_ok());
    for turn in [0, 8, 9] {
        let refused = ask(Some("xfr.copy.test."))
            .key_refusal(&keyed, turn)
            .expect_err("a refusal");
        assert!(
            matches!(refused, LoadRefused::KeyChanged { .. }),
            "{refused:?}"
        );
    }
}
