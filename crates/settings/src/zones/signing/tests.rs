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
        ("split_keys = true\n", "signing.split_keys"),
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
