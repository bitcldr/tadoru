//! `[signing]` of `zone.toml`: each value, each default, each refusal, and the switch of the
//! tests.

use super::super::*;
use super::hooks::open_signing_for_tests;
use zone::signed_file::Denial;
use zone::{PolicyAlgorithm, SigningPolicy};

/// `zone.toml` of `corp.example` with `head` and then the table `[signing]` of `lines`: its
/// policy, or the words of the refusal.
fn read(head: &str, lines: &str) -> Result<Option<SigningPolicy>, String> {
    let text = format!("name = \"corp.example\"\n{head}[signing]\n{lines}");
    let raw: raw::Zone = toml::from_str(&text).map_err(|error| error.to_string())?;
    let meta = Path::new(META);
    validate_meta(&raw, meta)
        .and_then(|checked| overrides_of(&raw, &checked, meta))
        .map(|overrides| overrides.signing().cloned())
        .map_err(|error| error.to_string())
}

fn policy(algorithm: PolicyAlgorithm, denial: Denial, days: u16) -> Option<SigningPolicy> {
    Some(SigningPolicy::new(algorithm, denial, days, false))
}

/// `enabled = true` is refused with its own words where no test opened signing, and the switch of
/// one thread opens no other thread and closes at the end of its guard.
/// Break: the refusal out of `policy_of`, or a switch of the whole process.
#[test]
fn signing_is_not_open_outside_the_switch() {
    let words = "signing a zone is not open in this build";
    assert!(read("", "enabled = true\n").unwrap_err().contains(words));
    {
        let _open = open_signing_for_tests();
        assert!(read("", "enabled = true\n").unwrap().is_some());
        let beside = std::thread::spawn(|| read("", "enabled = true\n"));
        assert!(beside.join().unwrap().unwrap_err().contains(words));
    }
    assert!(read("", "enabled = true\n").unwrap_err().contains(words));
}

/// A table that does not turn signing on gives no policy, and no switch is needed.
#[test]
fn a_table_that_is_off_signs_nothing() {
    for lines in ["", "enabled = false\n", "algorithm = \"ed25519\"\n"] {
        assert_eq!(read("", lines), Ok(None), "{lines:?}");
    }
}

/// Each default is in the policy, and each value of the table comes through.
#[test]
fn the_policy_holds_each_value_and_each_default() {
    let _open = open_signing_for_tests();
    let on = |lines: &str| read("", &format!("enabled = true\n{lines}")).unwrap();
    assert_eq!(
        on(""),
        policy(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec, 30)
    );
    assert_eq!(
        on(
            "algorithm = \"ecdsap256sha256\"\ndenial = \"nsec\"\nsignature_days = 30\nsplit_keys = false\n"
        ),
        on("")
    );
    assert_eq!(
        on("algorithm = \"ed25519\"\ndenial = \"nsec3\"\nsignature_days = 14\n"),
        policy(PolicyAlgorithm::Ed25519, Denial::Nsec3, 14)
    );
    assert_eq!(
        on("algorithm = \"rsasha256\"\nsignature_days = 90\n"),
        policy(PolicyAlgorithm::RsaSha256, Denial::Nsec, 90)
    );
}

/// A value outside its range or its words is refused with the name of its key, also where the
/// table is off.
/// Break: each check of `policy_of` taken out.
#[test]
fn a_wrong_value_is_refused_also_where_the_table_is_off() {
    let _open = open_signing_for_tests();
    for (lines, key) in [
        ("algorithm = \"rsasha1\"\n", "signing.algorithm"),
        ("algorithm = \"ED25519\"\n", "signing.algorithm"),
        ("denial = \"nsec5\"\n", "signing.denial"),
        ("signature_days = 13\n", "signing.signature_days"),
        ("signature_days = 91\n", "signing.signature_days"),
        ("zsk_days = 90\n", "signing.zsk_days"),
        ("days = 90\n", "unknown field"),
    ] {
        for head in ["enabled = true\n", "enabled = false\n"] {
            let refused = read("", &format!("{head}{lines}")).unwrap_err();
            assert!(refused.contains(key), "{lines:?}: {refused}");
        }
    }
}

/// `[signing]` belongs to a primary alone, on or off.
/// Break: `refuse_off_primary` out of `validate_meta`.
#[test]
fn every_other_kind_refuses_the_table() {
    let _open = open_signing_for_tests();
    for head in [
        "kind = \"stub\"\nprimaries = [\"10.0.0.53\"]\n",
        "kind = \"secondary\"\nprimaries = [\"10.0.0.53\"]\n",
        "kind = \"secondary_catalog\"\nprimaries = [\"10.0.0.53\"]\nmember_names = [\"example\"]\n",
        "kind = \"catalog\"\n",
    ] {
        let refused = read(head, "enabled = false\n").unwrap_err();
        assert!(
            refused.contains("signing") && refused.contains("is a table of a primary zone"),
            "{head:?}: {refused}"
        );
    }
}

/// Each build takes the settings of two keys, and signing itself stays closed where no test opened it. The
/// policy says two keys where one did.
/// Breaks: the settings of two keys need the switch. They open signing.
#[test]
fn two_keys_are_open_and_signing_is_not() {
    for lines in ["split_keys = true\n", "split_keys = true\nzsk_days = 40\n"] {
        for head in ["enabled = false\n", ""] {
            let policy = read("", &format!("{head}{lines}"));
            assert!(matches!(policy, Ok(None)), "{head:?}, {lines:?}");
        }
        let refused = read("", &format!("enabled = true\n{lines}")).unwrap_err();
        assert!(refused.contains("is not open"), "{lines:?}: {refused}");
    }
    let _open = open_signing_for_tests();
    let on = |lines: &str| {
        read("", &format!("enabled = true\n{lines}"))
            .unwrap()
            .unwrap()
    };
    assert!(on("split_keys = true\n").split_keys());
    assert!(!on("split_keys = false\n").split_keys());
    assert!(!on("").split_keys());
}

/// The days that [`zsk_days_in`] gives for `[signing]` with `lines`.
fn zsk_days(lines: &str) -> Result<Option<u16>, String> {
    let text = format!("name = \"corp.example\"\n[signing]\n{lines}");
    zsk_days_in(&text, Path::new(META)).map_err(|error| error.to_string())
}

/// The days of the key that signs the zone: 90 by default, 0 for good, 30 to 366, and a setting of a
/// zone with two keys alone. The table is judged also where it is off, and then it gives no days.
/// Breaks: either end of the range, no 0, and the days of a zone that is not signed.
#[test]
fn the_days_of_the_key_belong_to_a_zone_with_two_keys() {
    let _open = open_signing_for_tests();
    for (line, days) in [
        ("", 90),
        ("zsk_days = 0\n", 0),
        ("zsk_days = 30\n", 30),
        ("zsk_days = 366\n", 366),
    ] {
        let lines = format!("enabled = true\nsplit_keys = true\n{line}");
        assert_eq!(zsk_days(&lines), Ok(Some(days)), "{line:?}");
    }
    for days in [1, 29, 367] {
        for head in ["enabled = true\n", "enabled = false\n"] {
            let lines = format!("{head}split_keys = true\nzsk_days = {days}\n");
            for refused in [zsk_days(&lines).unwrap_err(), read("", &lines).unwrap_err()] {
                assert!(refused.contains("signing.zsk_days"), "{lines:?}: {refused}");
                assert!(refused.contains("30 to 366"), "{lines:?}: {refused}");
            }
        }
    }
    for days in [0, 90] {
        let lines = format!("enabled = true\nzsk_days = {days}\n");
        let refused = zsk_days(&lines).unwrap_err();
        assert!(refused.contains("a zone with two keys"), "{refused}");
    }
    assert_eq!(zsk_days("enabled = true\n"), Ok(None));
    assert_eq!(zsk_days("split_keys = true\nzsk_days = 90\n"), Ok(None));
    let unsigned = zsk_days_in("name = \"corp.example\"\n", Path::new(META));
    assert_eq!(unsigned.unwrap(), None);
}

/// The days are no part of the policy, so a change of them alone signs nothing.
/// Break: `zsk_days` in the policy.
#[test]
fn the_days_of_the_key_do_not_change_the_policy() {
    let _open = open_signing_for_tests();
    let with = |days: u16| {
        let lines = format!("enabled = true\nsplit_keys = true\nzsk_days = {days}\n");
        (
            read("", &lines).unwrap().unwrap(),
            zsk_days(&lines).unwrap(),
        )
    };
    let ((old, old_days), (new, new_days)) = (with(90), with(30));
    assert_eq!(old, new);
    assert_ne!(old_days, new_days);
}
