//! Each row of the table of the transitions, and each pair of sides against the rules that hold for
//! all of them.

use zone::PolicyAlgorithm;
use zone::signed_file::Denial;

use super::*;

type Judged = Option<Result<Transition, Refusal>>;
type Row<'z> = (
    &'static str,
    Option<Side<'z>>,
    Option<Side<'z>>,
    Option<Cause>,
    Judged,
);

fn policy(days: u16) -> SigningPolicy {
    SigningPolicy::new(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec, days, false)
}

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

fn side<'z>(id: &'z ZoneId, policy: Option<&'z SigningPolicy>, source: u8) -> Option<Side<'z>> {
    let source = Some([source; 32]);
    Some(Side {
        id,
        policy,
        enabled: true,
        source,
    })
}

/// The rows of the table, with a name for each. Each value of a side that a rule reads has a row
/// that changes it alone.
#[test]
fn each_row_of_the_table_has_its_answer() {
    let (a, b) = (id("a"), id("b"));
    let (thirty, sixty) = (policy(30), policy(60));
    let nsec3 = SigningPolicy::new(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec3, 30, false);
    let split = SigningPolicy::new(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec, 30, true);
    let ed25519 = SigningPolicy::new(PolicyAlgorithm::Ed25519, Denial::Nsec, 30, false);
    let signed = side(&a, Some(&thirty), 1);
    let plain = side(&a, None, 1);
    let unknown = Some(Side {
        source: None,
        ..signed.unwrap()
    });
    let [signed_off, more_off] = [1, 2].map(|source| {
        side(&a, Some(&thirty), source).map(|side| Side {
            enabled: false,
            ..side
        })
    });
    let served = Some(Cause::Served);
    let ok = |transition| Some(Ok(transition));
    let no = |refusal| Some(Err(refusal));
    let rows: Vec<Row<'_>> = vec![
        ("not signed", plain, side(&b, None, 2), None, None),
        ("the same", signed, signed, served, ok(Transition::Carried)),
        (
            "not served yet",
            signed,
            signed,
            None,
            ok(Transition::Carried),
        ),
        (
            "a record",
            signed,
            side(&a, Some(&thirty), 2),
            served,
            ok(Transition::Signs),
        ),
        (
            "no source before",
            unknown,
            signed,
            served,
            ok(Transition::Signs),
        ),
        (
            "no source at all",
            unknown,
            unknown,
            served,
            ok(Transition::Signs),
        ),
        (
            "the days",
            signed,
            side(&a, Some(&sixty), 1),
            served,
            ok(Transition::LaterDays),
        ),
        (
            "the days and a record",
            signed,
            side(&a, Some(&sixty), 2),
            served,
            ok(Transition::Signs),
        ),
        ("a first policy", plain, signed, None, ok(Transition::Signs)),
        ("a new zone", None, signed, None, ok(Transition::Signs)),
        (
            "a new id of an unsigned name",
            side(&b, None, 1),
            signed,
            None,
            ok(Transition::Signs),
        ),
        ("the policy goes", signed, plain, served, no(Refusal::Ends)),
        ("the zone goes", signed, None, served, no(Refusal::Ends)),
        (
            "it goes before it was served",
            signed,
            None,
            None,
            no(Refusal::Ends),
        ),
        (
            "an unsigned zone at a signed name",
            None,
            plain,
            served,
            no(Refusal::Ends),
        ),
        (
            "another id",
            signed,
            side(&b, Some(&thirty), 1),
            served,
            no(Refusal::OtherId),
        ),
        (
            "another id, not served",
            signed,
            side(&b, Some(&thirty), 1),
            None,
            no(Refusal::OtherId),
        ),
        (
            "another denial",
            signed,
            side(&a, Some(&nsec3), 1),
            served,
            no(Refusal::OtherForm),
        ),
        (
            "two keys in place of one",
            signed,
            side(&a, Some(&split), 1),
            served,
            no(Refusal::OtherForm),
        ),
        (
            "one key in place of two, and a record",
            side(&a, Some(&split), 1),
            side(&a, Some(&thirty), 2),
            served,
            no(Refusal::OtherForm),
        ),
        (
            "two keys as before",
            side(&a, Some(&split), 1),
            side(&a, Some(&split), 1),
            served,
            ok(Transition::Carried),
        ),
        (
            "another algorithm",
            signed,
            side(&a, Some(&ed25519), 2),
            served,
            no(Refusal::OtherForm),
        ),
        (
            "turned off",
            signed,
            signed_off,
            served,
            no(Refusal::TurnsOff),
        ),
        (
            "turned off before it was served",
            signed,
            signed_off,
            None,
            no(Refusal::TurnsOff),
        ),
        (
            "off as before",
            signed_off,
            more_off,
            served,
            ok(Transition::Off),
        ),
        ("new and off", None, signed_off, None, ok(Transition::Off)),
        (
            "a policy and off",
            plain,
            signed_off,
            None,
            ok(Transition::Off),
        ),
        ("turned on", signed_off, signed, None, ok(Transition::Signs)),
        ("held", signed, signed, Some(Cause::Held), no(Refusal::Held)),
        (
            "held with no zone",
            None,
            None,
            Some(Cause::Held),
            no(Refusal::Held),
        ),
        ("owed", signed, signed, Some(Cause::Owed), no(Refusal::Owed)),
    ];
    for (what, before, after, cause, expected) in rows {
        assert_eq!(judge(before, after, cause, false), expected, "{what}");
    }
}

/// Over each pair of sides: a name that is protected or signed is never passed over, a version is
/// carried only where nothing changed, and a name with no signed zone after the change is refused.
/// Break: a rule that looks at one side alone.
#[test]
fn no_pair_of_sides_loses_a_signed_name() {
    let ids = [id("a"), id("b")];
    let policies = [None, Some(policy(30)), Some(policy(60))];
    let mut sides = vec![None];
    for id in &ids {
        for policy in &policies {
            for source in [None, Some([1; 32]), Some([2; 32])] {
                for enabled in [true, false] {
                    sides.push(Some(Side {
                        id,
                        policy: policy.as_ref(),
                        enabled,
                        source,
                    }));
                }
            }
        }
    }
    let causes = [
        None,
        Some(Cause::Owed),
        Some(Cause::Served),
        Some(Cause::Held),
    ];
    for before in &sides {
        for after in &sides {
            for cause in causes {
                let signed =
                    |side: &Option<Side<'_>>| side.is_some_and(|side| side.policy.is_some());
                let judged = judge(*before, *after, cause, false);
                let what = format!("{before:?} {after:?} {cause:?}");
                assert_eq!(
                    judged.is_none(),
                    !signed(before) && !signed(after) && cause.is_none(),
                    "{what}"
                );
                if judged.is_some_and(|judged| judged.is_ok()) {
                    assert!(signed(after), "{what}");
                    assert!(!matches!(cause, Some(Cause::Held | Cause::Owed)), "{what}");
                }
                if judged == Some(Ok(Transition::Carried)) {
                    let (before, after) = (before.unwrap(), after.unwrap());
                    assert_eq!(before.id, after.id, "{what}");
                    assert_eq!(before.policy, after.policy, "{what}");
                    assert!(
                        before.source.is_some() && before.source == after.source,
                        "{what}"
                    );
                }
            }
        }
    }
}

/// The thaw of a zone gets a decision for each signed zone, and it keeps each refusal but the one of a
/// hold. A held zone with a policy before and after makes no version.
/// Breaks: a thaw with no edit is carried. A hold passes another form, or a zone that was not signed.
#[test]
fn a_thaw_writes_its_frame_by_a_decision() {
    let (a, b) = (id("a"), id("b"));
    let (thirty, sixty) = (policy(30), policy(60));
    let nsec3 = SigningPolicy::new(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec3, 30, false);
    let signed = side(&a, Some(&thirty), 1);
    let plain = side(&a, None, 1);
    let edited = side(&a, Some(&thirty), 2);
    let (served, held) = (Some(Cause::Served), Some(Cause::Held));
    let rows: Vec<Row<'_>> = vec![
        ("not signed", plain, side(&a, None, 2), None, None),
        (
            "no edit",
            signed,
            signed,
            served,
            Some(Ok(Transition::Thaws)),
        ),
        (
            "a record",
            signed,
            edited,
            served,
            Some(Ok(Transition::Signs)),
        ),
        (
            "a first policy",
            plain,
            edited,
            None,
            Some(Ok(Transition::Signs)),
        ),
        (
            "the days",
            signed,
            side(&a, Some(&sixty), 1),
            served,
            Some(Ok(Transition::LaterDays)),
        ),
        ("held", signed, signed, held, Some(Ok(Transition::Thaws))),
        (
            "held, a record",
            signed,
            edited,
            held,
            Some(Ok(Transition::Thaws)),
        ),
        (
            "held, a first policy",
            plain,
            edited,
            held,
            Some(Err(Refusal::Held)),
        ),
        (
            "held, a new zone",
            None,
            edited,
            held,
            Some(Err(Refusal::Held)),
        ),
        (
            "held, another id",
            side(&b, Some(&thirty), 1),
            edited,
            held,
            Some(Err(Refusal::OtherId)),
        ),
        (
            "held, another denial",
            signed,
            side(&a, Some(&nsec3), 1),
            held,
            Some(Err(Refusal::OtherForm)),
        ),
        (
            "held, no policy",
            signed,
            plain,
            held,
            Some(Err(Refusal::Ends)),
        ),
        (
            "owed",
            signed,
            signed,
            Some(Cause::Owed),
            Some(Err(Refusal::Owed)),
        ),
    ];
    for (what, before, after, cause, expected) in rows {
        assert_eq!(judge(before, after, cause, true), expected, "{what}");
    }
}

/// The refusal of another form names each value that a signed zone keeps, because the user has to put
/// back the one that changed.
#[test]
fn the_refusal_of_another_form_names_each_value() {
    let said = Refusal::OtherForm.says();
    for value in ["algorithm", "split_keys", "denial"] {
        assert!(said.contains(value), "{value}: {said}");
    }
}
