//! Each row of the two tables, and each pair of sides against the rules that hold for all of them.

use signer::{KeyFileError, KeyMode, SigningAlgorithm};
use tadoru_core::{SecretFault, UnixSeconds};
use zone::PolicyAlgorithm;
use zone::signed_file::Denial;

use super::super::key_read::Reads;
use super::*;

const SERVED: KeyFileId = KeyFileId::from_octets([1; 32]);
const OTHER: KeyFileId = KeyFileId::from_octets([2; 32]);

fn policy_of(algorithm: PolicyAlgorithm, denial: Denial, days: u16) -> SigningPolicy {
    SigningPolicy::new(algorithm, denial, days, false)
}

fn policy(days: u16) -> SigningPolicy {
    policy_of(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec, days)
}

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

fn side<'z>(id: &'z ZoneId, policy: Option<&'z SigningPolicy>, source: u8) -> Option<Side<'z>> {
    Some(Side {
        id,
        kind: Kind::Primary,
        policy,
        enabled: true,
        source: Some([source; 32]),
        served_denial: Some(Denial::Nsec),
    })
}

fn off(side: Option<Side<'_>>) -> Option<Side<'_>> {
    side.map(|side| Side {
        enabled: false,
        ..side
    })
}

fn of_kind(side: Option<Side<'_>>, kind: Kind) -> Option<Side<'_>> {
    side.map(|side| Side { kind, ..side })
}

fn keys(identity: KeyFileId, algorithm: SigningAlgorithm) -> KeyRead {
    KeyRead::Reads(Reads {
        identity,
        algorithm,
        mode: KeyMode::Csk,
    })
}

/// The keys that a table with `split_keys = true` asks for.
fn two_keys() -> KeyRead {
    KeyRead::Reads(Reads {
        identity: SERVED,
        algorithm: SigningAlgorithm::EcdsaP256Sha256,
        mode: KeyMode::KskZsk,
    })
}

fn permission() -> Permission {
    Permission::shown(state::PermissionEvidence {
        text: String::from("a test"),
        at: UnixSeconds::new(1),
    })
}

/// Each row of the first table with each fact that it is about, with a permission and with none.
/// Breaks: a way out reads as a change. A name that never served is protected. A change in a hold
/// leaves. A name that left already is refused.
#[test]
fn each_way_out_of_the_signed_state_is_named() {
    let (a, b) = (id("a"), id("b"));
    let thirty = policy(30);
    let new = Name::from_text("new.test").unwrap();
    let signed = side(&a, Some(&thirty), 1);
    let plain = side(&a, None, 1);
    let other = side(&b, None, 1);
    let other_signed = side(&b, Some(&thirty), 1);
    let secondary = of_kind(plain, Kind::NeverSigned);
    let stub = of_kind(plain, Kind::NoRecords);
    let ways = [
        ("another kind", signed, secondary, None, Way::OtherKind),
        ("a stub", signed, stub, None, Way::OtherKind),
        ("no policy", signed, plain, None, Way::Off),
        (
            "no policy of a zone that is off",
            off(signed),
            off(plain),
            None,
            Way::Off,
        ),
        ("another id", signed, other, None, Way::OtherZone(b.clone())),
        (
            "another id, signed",
            signed,
            other_signed,
            None,
            Way::OtherZone(b.clone()),
        ),
        // The id that was here has another name, and another zone takes this one.
        (
            "a swap",
            signed,
            other_signed,
            Some(&new),
            Way::OtherZone(b.clone()),
        ),
        (
            "renamed",
            signed,
            None,
            Some(&new),
            Way::Renamed(new.clone()),
        ),
        ("gone", signed, None, None, Way::Gone),
    ];
    for (what, before, after, renamed, way) in ways {
        for cause in [Cause::Served, Cause::Held] {
            let pair = Pair {
                before,
                after,
                cause: Some(cause),
            };
            let ask =
                |permitted: Option<Permission>| place(&pair, true, renamed, || false, || permitted);
            let what = format!("{what}, {cause:?}");
            assert_eq!(ask(None), Some(Err(Refusal::Leaves(way.clone()))), "{what}");
            let leaves = Place::Leaves(way.clone(), permission());
            assert_eq!(ask(Some(permission())), Some(Ok(leaves)), "{what}");
        }
        let never = Pair {
            before,
            after,
            cause: None,
        };
        let free = match after.is_some_and(|side| side.policy.is_some()) {
            true => Place::Signed,
            false => Place::Free,
        };
        let asked = place(&never, true, renamed, || false, || None);
        assert_eq!(asked, Some(Ok(free)), "{what}, never served");
    }
}

/// The rows of a name that leaves nothing.
/// Breaks: a table that comes back is refused in a hold. A held zone counts as a signed one. A name
/// with a step that is open takes a change.
#[test]
fn a_name_that_stays_is_signed_or_in_a_hold() {
    let (a, b) = (id("a"), id("b"));
    let thirty = policy(30);
    let signed = side(&a, Some(&thirty), 1);
    let plain = side(&a, None, 1);
    let (served, held) = (Some(Cause::Served), Some(Cause::Held));
    let rows = [
        ("signed", signed, signed, served, Place::Signed),
        ("turned off", signed, off(signed), served, Place::Signed),
        ("the table comes back", plain, signed, served, Place::Signed),
        ("a new zone", None, signed, served, Place::Signed),
        (
            "another id comes",
            side(&b, None, 1),
            signed,
            served,
            Place::Signed,
        ),
        ("held", signed, signed, held, Place::InHold),
        ("held, the table comes", plain, signed, held, Place::InHold),
        ("held, a new zone", None, signed, held, Place::InHold),
        (
            "unsigned before and after",
            plain,
            plain,
            served,
            Place::InHold,
        ),
        ("held, unsigned", plain, plain, held, Place::InHold),
        ("an unsigned zone goes", plain, None, served, Place::InHold),
        (
            "held, an unsigned zone goes",
            plain,
            None,
            held,
            Place::InHold,
        ),
        ("an unsigned zone comes", None, plain, held, Place::InHold),
        ("a first policy", plain, signed, None, Place::Signed),
    ];
    for (what, before, after, cause, expected) in rows {
        let pair = Pair {
            before,
            after,
            cause,
        };
        // No row here asks for the freeze or for a permission.
        let asked = place(&pair, true, None, || panic!("{what}"), || panic!("{what}"));
        assert_eq!(asked, Some(Ok(expected)), "{what}");
    }
    let of = |cause, before, after| Pair {
        before,
        after,
        cause,
    };
    let ask = |pair: Pair<'_>| place(&pair, true, None, || false, || Some(permission()));
    assert_eq!(ask(of(None, plain, side(&b, None, 2))), None);
    let owed = Some(Cause::Owed);
    for pair in [
        of(owed, signed, signed),
        of(owed, signed, None),
        of(owed, plain, plain),
    ] {
        assert_eq!(ask(pair), Some(Err(Refusal::Owed)));
    }
}

/// A frozen zone keeps its signing, also with a permission: with no signature it would stop at once.
/// Break: the permission is asked first.
#[test]
fn no_permission_ends_the_signing_of_a_frozen_zone() {
    let a = id("a");
    let thirty = policy(30);
    for cause in [Cause::Served, Cause::Held] {
        let mut pair = Pair {
            before: side(&a, Some(&thirty), 1),
            after: side(&a, None, 1),
            cause: Some(cause),
        };
        let ask = |pair: &Pair<'_>| place(pair, true, None, || true, || Some(permission()));
        assert_eq!(ask(&pair), Some(Err(Refusal::Frozen)));
        // A zone that goes has no answer that a thaw gives back.
        pair.after = None;
        assert!(matches!(ask(&pair), Some(Ok(Place::Leaves(Way::Gone, _)))));
    }
}

/// While the facts of the signing are lost, a policy says that the zone can be one that was served
/// signed. Break: the zone is free.
#[test]
fn a_policy_stays_while_the_facts_are_lost() {
    let a = id("a");
    let thirty = policy(30);
    let pair = Pair {
        before: side(&a, Some(&thirty), 1),
        after: side(&a, None, 1),
        cause: None,
    };
    let asked = place(&pair, false, None, || false, || None);
    assert_eq!(asked, Some(Err(Refusal::Unknown)));
}

type Row<'z> = (
    &'static str,
    Option<Side<'z>>,
    Option<Side<'z>>,
    Result<Transition, Refusal>,
);

/// The rows of a zone that is signed, with the key file that served last. Each value of a side that
/// a rule reads has a row that changes it alone.
#[test]
fn each_change_of_a_signed_zone_has_its_answer() {
    let (a, b) = (id("a"), id("b"));
    let (thirty, sixty) = (policy(30), policy(60));
    let nsec3 = policy_of(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec3, 30);
    let ed25519 = policy_of(PolicyAlgorithm::Ed25519, Denial::Nsec, 30);
    let signed = side(&a, Some(&thirty), 1);
    let unknown = signed.map(|side| Side {
        source: None,
        ..side
    });
    let common: Vec<Row<'_>> = vec![
        ("the same", signed, signed, Ok(Transition::Carried)),
        (
            "a record",
            signed,
            side(&a, Some(&thirty), 2),
            Ok(Transition::Signs),
        ),
        ("no source before", unknown, signed, Ok(Transition::Signs)),
        ("no source at all", unknown, unknown, Ok(Transition::Signs)),
        (
            "the days",
            signed,
            side(&a, Some(&sixty), 1),
            Ok(Transition::LaterDays),
        ),
        (
            "the days and a record",
            signed,
            side(&a, Some(&sixty), 2),
            Ok(Transition::Signs),
        ),
        (
            "a first policy",
            side(&a, None, 1),
            signed,
            Ok(Transition::Signs),
        ),
        ("a new zone", None, signed, Ok(Transition::Signs)),
        (
            "another id that was not signed",
            side(&b, None, 1),
            signed,
            Ok(Transition::Signs),
        ),
        ("turned off", signed, off(signed), Ok(Transition::Off)),
        (
            "off as before",
            off(signed),
            off(signed),
            Ok(Transition::Off),
        ),
        ("new and off", None, off(signed), Ok(Transition::Off)),
        ("turned on", off(signed), signed, Ok(Transition::Signs)),
    ];
    let ask = |before, after, cause| {
        let pair = Pair {
            before,
            after,
            cause,
        };
        let own = || keys(SERVED, SigningAlgorithm::EcdsaP256Sha256);
        judge(&pair, false, Some(SERVED), own)
    };
    for (what, before, after, expected) in &common {
        for cause in [None, Some(Cause::Served)] {
            assert_eq!(ask(*before, *after, cause), *expected, "{what}, {cause:?}");
        }
    }
    // The form of a zone that is served signed stays, and one that never was takes another.
    for form in [&nsec3, &ed25519] {
        for after in [side(&a, Some(form), 1), off(side(&a, Some(form), 1))] {
            let served = ask(signed, after, Some(Cause::Served));
            assert_eq!(served, Err(Refusal::OtherForm), "{form:?}");
        }
        let never = ask(signed, side(&a, Some(form), 1), None);
        assert_eq!(never, Ok(Transition::Signs), "{form:?}");
    }
}

/// What the key file says to a zone that is served signed.
/// Breaks: the identity is not compared, for a version or for the days. A file that is not there says
/// nothing to the days, and neither does one that this process cannot open. The key is asked where
/// nothing is signed.
#[test]
fn a_signed_zone_takes_only_the_key_file_that_served_it() {
    let a = id("a");
    let (thirty, sixty) = (policy(30), policy(60));
    let signed = side(&a, Some(&thirty), 1);
    let record = side(&a, Some(&thirty), 2);
    let days = side(&a, Some(&sixty), 1);
    let own = SigningAlgorithm::EcdsaP256Sha256;
    let failed = KeyFileFault::Content(KeyFileError::Tag);
    let ask = |after, served, read: KeyRead| {
        let pair = Pair {
            before: signed,
            after,
            cause: Some(Cause::Served),
        };
        judge(&pair, false, served, || read)
    };
    let served = Some(SERVED);
    for after in [record, days] {
        let other = ask(after, served, keys(OTHER, own));
        assert_eq!(other, Err(Refusal::OtherKey));
        assert!(ask(after, served, keys(SERVED, own)).is_ok());
        // A build before this one did not note the key file.
        assert!(ask(after, None, keys(OTHER, own)).is_ok());
    }
    assert_eq!(ask(days, served, KeyRead::Missing), Err(Refusal::NoKey));
    let unread = ask(days, served, KeyRead::Fault(failed));
    assert_eq!(unread, Err(Refusal::KeyUnread(failed)));
    // No later step of the days asks for the file.
    assert_eq!(
        ask(days, served, KeyRead::NotOpen),
        Err(Refusal::KeyNotOpen)
    );
    // The step that signs reads the file and says why.
    assert_eq!(ask(record, served, KeyRead::Missing), Ok(Transition::Signs));
    for after in [signed, off(signed), off(record)] {
        let pair = Pair {
            before: signed,
            after,
            cause: Some(Cause::Served),
        };
        let asked = judge(&pair, false, served, || panic!("no key is asked"));
        assert!(asked.is_ok(), "{asked:?}");
    }
}

/// A table that an adoption brought beside the keys that serve comes back to them, and it takes no
/// other way.
/// Breaks: the table before decides alone. Another key file with the new algorithm lets it pass. A
/// key file that is not there is told as a wrong table. The same records ask for a new version.
#[test]
fn a_wrong_table_comes_back_to_the_keys() {
    let a = id("a");
    let wrong = policy_of(PolicyAlgorithm::Ed25519, Denial::Nsec, 30);
    let right = policy(30);
    let own = SigningAlgorithm::EcdsaP256Sha256;
    let ask = |after, read: KeyRead| {
        let pair = Pair {
            before: side(&a, Some(&wrong), 1),
            after,
            cause: Some(Cause::Served),
        };
        judge(&pair, false, Some(SERVED), || read)
    };
    let back = side(&a, Some(&right), 1);
    assert_eq!(ask(back, keys(SERVED, own)), Ok(Transition::LaterDays));
    let edited = side(&a, Some(&right), 2);
    assert_eq!(ask(edited, keys(SERVED, own)), Ok(Transition::Signs));
    assert_eq!(ask(off(back), keys(SERVED, own)), Ok(Transition::Off));
    let failed = KeyFileFault::Content(KeyFileError::Tag);
    for (read, refusal) in [
        (keys(OTHER, own), Refusal::OtherKey),
        (keys(SERVED, SigningAlgorithm::Ed25519), Refusal::OtherForm),
        (two_keys(), Refusal::OtherForm),
        (KeyRead::Missing, Refusal::NoKey),
        (KeyRead::Fault(failed), Refusal::KeyUnread(failed)),
        (KeyRead::NotOpen, Refusal::KeyNotOpen),
    ] {
        assert_eq!(ask(back, read), Err(refusal), "{read:?}");
    }
    let rsa = policy_of(PolicyAlgorithm::RsaSha256, Denial::Nsec, 30);
    let third = ask(side(&a, Some(&rsa), 1), keys(SERVED, own));
    assert_eq!(third, Err(Refusal::OtherForm));
}

/// The denial comes back only to the signed version that serves, with the served key and the same
/// records. Each other change of it is refused, and the refusal says the step that helps.
/// Breaks: the denial of the version is not asked, or the records, or the key. A zone that waits for
/// its signature keeps its wait.
#[test]
fn a_wrong_denial_comes_back_to_the_version_that_serves() {
    let a = id("a");
    let own = SigningAlgorithm::EcdsaP256Sha256;
    let (nsec, nsec3) = (
        policy(30),
        policy_of(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec3, 30),
    );
    let both = policy_of(PolicyAlgorithm::Ed25519, Denial::Nsec3, 30);
    let algorithm = policy_of(PolicyAlgorithm::Ed25519, Denial::Nsec, 30);
    let (later, refused) = (Ok(Transition::LaterDays), Err(Refusal::OtherForm));
    let not_served = Err(Refusal::DenialNotServed);
    let served = Some(Denial::Nsec);
    let good = keys(SERVED, own);
    let rows = [
        ("both", &both, served, &nsec, 1, good, later.clone()),
        ("the denial", &nsec3, served, &nsec, 1, good, later),
        (
            "other records",
            &both,
            served,
            &nsec,
            2,
            good,
            not_served.clone(),
        ),
        (
            "the denial, other records",
            &nsec3,
            served,
            &nsec,
            2,
            good,
            refused.clone(),
        ),
        (
            "no version",
            &both,
            None,
            &nsec,
            1,
            good,
            not_served.clone(),
        ),
        (
            "another version",
            &both,
            Some(Denial::Nsec3),
            &nsec,
            1,
            good,
            not_served,
        ),
        (
            "the denial, no version",
            &nsec3,
            None,
            &nsec,
            1,
            good,
            refused.clone(),
        ),
        (
            "another denial",
            &nsec,
            served,
            &nsec3,
            1,
            good,
            refused.clone(),
        ),
        (
            "another key",
            &both,
            served,
            &nsec,
            1,
            keys(OTHER, own),
            Err(Refusal::OtherKey),
        ),
        (
            "no key",
            &nsec3,
            served,
            &nsec,
            1,
            KeyRead::Missing,
            Err(Refusal::NoKey),
        ),
        (
            "the algorithm of no key",
            &both,
            served,
            &nsec,
            1,
            keys(SERVED, SigningAlgorithm::Ed25519),
            refused,
        ),
        (
            "the algorithm, no version",
            &algorithm,
            None,
            &nsec,
            1,
            good,
            Ok(Transition::Signs),
        ),
    ];
    for (what, was, served_denial, is, source, read, expected) in rows {
        let before = side(&a, Some(was), 1).map(|side| Side {
            served_denial,
            ..side
        });
        let pair = Pair {
            before,
            after: side(&a, Some(is), source),
            cause: Some(Cause::Served),
        };
        let asked = judge(&pair, false, Some(SERVED), || read);
        assert_eq!(asked, expected, "{what}");
    }
}

/// What a held zone may change: all but an algorithm that its key file contradicts. A file that is
/// not there or is damaged contradicts nothing, and one that can be a good file refuses.
/// Breaks: the table is not compared with the key file. Each fault is one answer.
#[test]
fn a_held_zone_takes_each_edit_that_fits_its_key_file() {
    let a = id("a");
    let (thirty, sixty) = (policy(30), policy(60));
    let nsec3 = policy_of(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec3, 30);
    let ed25519 = policy_of(PolicyAlgorithm::Ed25519, Denial::Nsec, 30);
    let signed = side(&a, Some(&thirty), 1);
    let plain = side(&a, None, 1);
    let of = |before, after| Pair {
        before,
        after,
        cause: Some(Cause::Held),
    };
    for after in [
        side(&a, Some(&thirty), 2),
        side(&a, Some(&sixty), 1),
        side(&a, Some(&nsec3), 1),
    ] {
        let asked = judge(&of(signed, after), false, Some(SERVED), || panic!("no key"));
        assert_eq!(asked, Ok(Transition::InHold));
    }
    let asked = judge(&of(plain, plain), false, None, || panic!("no key"));
    assert_eq!(asked, Ok(Transition::InHold));
    let content = KeyFileFault::Content;
    let step = KeyFileFault::Step {
        step: "a read",
        code: None,
    };
    let refused = KeyFileFault::Refused(SecretFault::WrongMode);
    let new = SigningAlgorithm::Ed25519;
    let reads = [
        (keys(OTHER, new), Ok(Transition::InHold)),
        (
            keys(SERVED, SigningAlgorithm::EcdsaP256Sha256),
            Err(Refusal::NotTheKeys(
                SigningAlgorithm::EcdsaP256Sha256,
                KeyMode::Csk,
            )),
        ),
        (KeyRead::Missing, Ok(Transition::InHold)),
        (
            KeyRead::Fault(content(KeyFileError::Tag)),
            Ok(Transition::InHold),
        ),
        (
            KeyRead::Fault(content(KeyFileError::Version)),
            Err(Refusal::KeyUnread(content(KeyFileError::Version))),
        ),
        (
            KeyRead::Fault(content(KeyFileError::OtherApex)),
            Err(Refusal::KeyUnread(content(KeyFileError::OtherApex))),
        ),
        (KeyRead::Fault(refused), Err(Refusal::KeyUnread(refused))),
        (KeyRead::Fault(step), Err(Refusal::KeyUnread(step))),
        (KeyRead::NotOpen, Err(Refusal::KeyNotOpen)),
    ];
    // Another algorithm, and a table that comes back to a zone with none.
    for before in [signed, plain, None] {
        for (read, expected) in &reads {
            let pair = of(before, side(&a, Some(&ed25519), 1));
            let asked = judge(&pair, false, Some(SERVED), || *read);
            assert_eq!(asked, *expected, "{before:?} {read:?}");
        }
    }
}

/// The thaw of a zone gets a decision for each signed or held zone, and it keeps each refusal. A
/// held zone makes no version, with a policy or with none.
/// Breaks: a thaw with no edit is carried. A held zone with no policy keeps its freeze.
#[test]
fn a_thaw_writes_its_frame_by_a_decision() {
    let a = id("a");
    let (thirty, sixty) = (policy(30), policy(60));
    let signed = side(&a, Some(&thirty), 1);
    let plain = side(&a, None, 1);
    let edited = side(&a, Some(&thirty), 2);
    let nsec3 = policy_of(PolicyAlgorithm::EcdsaP256Sha256, Denial::Nsec3, 30);
    let (served, held) = (Some(Cause::Served), Some(Cause::Held));
    let later = side(&a, Some(&sixty), 1);
    let form = side(&a, Some(&nsec3), 1);
    let rows = [
        ("no edit", signed, signed, served, Ok(Transition::Thaws)),
        ("a record", signed, edited, served, Ok(Transition::Signs)),
        ("a first policy", plain, edited, None, Ok(Transition::Signs)),
        ("the days", signed, later, served, Ok(Transition::LaterDays)),
        ("off", off(signed), off(signed), served, Ok(Transition::Off)),
        ("a form", signed, form, served, Err(Refusal::OtherForm)),
        ("held", signed, signed, held, Ok(Transition::Thaws)),
        (
            "held, a record",
            signed,
            edited,
            held,
            Ok(Transition::Thaws),
        ),
        ("held, a policy", plain, edited, held, Ok(Transition::Thaws)),
        ("held, no policy", plain, plain, held, Ok(Transition::Thaws)),
        (
            "held, off",
            off(signed),
            off(signed),
            held,
            Ok(Transition::Thaws),
        ),
    ];
    for (what, before, after, cause, expected) in rows {
        let pair = Pair {
            before,
            after,
            cause,
        };
        let own = || keys(SERVED, SigningAlgorithm::EcdsaP256Sha256);
        assert_eq!(judge(&pair, true, Some(SERVED), own), expected, "{what}");
    }
}

/// Over each pair of sides and each key file: a protected name leaves only by a permission, a version
/// is carried only where nothing changed, no held or unsigned zone gets a version, and no zone that
/// is served signed gets one by another key file.
/// Break: a rule that looks at one side alone.
#[test]
fn no_pair_of_sides_loses_a_signed_name() {
    let ids = [id("a"), id("b")];
    let ed25519 = policy_of(PolicyAlgorithm::Ed25519, Denial::Nsec, 30);
    let policies = [None, Some(policy(30)), Some(policy(60)), Some(ed25519)];
    let mut sides = vec![None];
    for id in &ids {
        for policy in &policies {
            for source in [None, Some([1; 32]), Some([2; 32])] {
                for enabled in [true, false] {
                    sides.push(Some(Side {
                        id,
                        kind: Kind::Primary,
                        policy: policy.as_ref(),
                        enabled,
                        source,
                        served_denial: Some(Denial::Nsec),
                    }));
                }
            }
        }
        sides.push(of_kind(side(id, None, 1), Kind::NeverSigned));
    }
    let causes = [
        None,
        Some(Cause::Owed),
        Some(Cause::Served),
        Some(Cause::Held),
    ];
    let reads = [
        KeyRead::Missing,
        keys(SERVED, SigningAlgorithm::EcdsaP256Sha256),
        keys(OTHER, SigningAlgorithm::EcdsaP256Sha256),
        keys(OTHER, SigningAlgorithm::Ed25519),
    ];
    let is_signed = |side: Option<Side<'_>>| side.is_some_and(|side| side.policy.is_some());
    for before in &sides {
        for after in &sides {
            for cause in causes {
                let pair = Pair {
                    before: *before,
                    after: *after,
                    cause,
                };
                let what = format!("{pair:?}");
                let placed = place(&pair, true, None, || false, || None);
                let (was, is) = (is_signed(*before), is_signed(*after));
                assert_eq!(placed.is_none(), !was && !is && cause.is_none(), "{what}");
                let protected = matches!(cause, Some(Cause::Served | Cause::Held));
                if protected && was && !is {
                    assert!(matches!(placed, Some(Err(Refusal::Leaves(_)))), "{what}");
                }
                if !matches!(placed, Some(Ok(Place::Signed | Place::InHold))) {
                    continue;
                }
                for read in reads {
                    let judged = judge(&pair, false, Some(SERVED), || read);
                    let what = format!("{what} {read:?}");
                    if judged == Ok(Transition::Signs) {
                        assert!(is && cause != Some(Cause::Held), "{what}");
                        assert!(after.unwrap().enabled, "{what}");
                        let other = matches!(read, KeyRead::Reads(keys) if keys.identity == OTHER);
                        assert!(cause.is_none() || !other, "{what}");
                    }
                    if judged == Ok(Transition::Carried) {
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
}

/// A refusal of the key file names its path and the step that helps, and a refusal of the table names
/// the algorithm of the key file.
/// Break: a read that failed asks for another file.
#[test]
fn a_refusal_of_the_key_file_says_what_helps() {
    let a = id("a");
    let says = |refusal: Refusal| {
        let name = Name::from_text("a.test").unwrap();
        refusal.error(Path::new("/etc"), &a, &name).to_string()
    };
    let step = KeyFileFault::Step {
        step: "a read",
        code: None,
    };
    let failed = says(Refusal::KeyUnread(step));
    assert!(
        failed.contains("secrets/dnssec/a/keys.toml") && failed.contains("Try again"),
        "{failed}"
    );
    let bad = KeyFileFault::Refused(SecretFault::WrongMode);
    let bad = says(Refusal::KeyUnread(bad));
    assert!(
        bad.contains("secrets/dnssec/a/keys.toml") && bad.contains("Put back a key file"),
        "{bad}"
    );
    let table = says(Refusal::NotTheKeys(
        SigningAlgorithm::EcdsaP256Sha256,
        KeyMode::Csk,
    ));
    assert!(table.contains("is ecdsap256sha256"), "{table}");
}

/// `split_keys` is a part of the keys that a table asks for, as the algorithm is. A signed zone keeps it,
/// a wrong one comes back to the key file, and a table of a held zone has to fit that file.
/// Breaks: another `split_keys` reads as other days. The way back asks for the algorithm alone. A hold
/// does not ask the key file. The number of the keys is not compared with the file.
#[test]
fn another_number_of_keys_is_another_form() {
    let a = id("a");
    let policy =
        |denial, split| SigningPolicy::new(PolicyAlgorithm::EcdsaP256Sha256, denial, 30, split);
    let one = policy(Denial::Nsec, false);
    let two = policy(Denial::Nsec, true);
    let two_nsec3 = policy(Denial::Nsec3, true);
    let one_key = keys(SERVED, SigningAlgorithm::EcdsaP256Sha256);
    let ask = |was, (is, source), read, cause| {
        let pair = Pair {
            before: side(&a, Some(was), 1),
            after: side(&a, Some(is), source),
            cause,
        };
        judge(&pair, false, Some(SERVED), || read)
    };
    let (served, held) = (Some(Cause::Served), Some(Cause::Held));
    for (was, is, own, other) in [
        (&one, &two, two_keys(), one_key),
        (&two, &one, one_key, two_keys()),
    ] {
        let mode = |read| match read {
            KeyRead::Reads(keys) => keys.mode,
            _ => panic!("no keys"),
        };
        let not_these = Refusal::NotTheKeys(SigningAlgorithm::EcdsaP256Sha256, mode(other));
        assert_eq!(ask(was, (is, 1), other, served), Err(Refusal::OtherForm));
        assert_eq!(ask(was, (is, 1), own, served), Ok(Transition::LaterDays));
        assert_eq!(ask(was, (is, 2), own, served), Ok(Transition::Signs));
        assert_eq!(ask(was, (is, 1), other, None), Ok(Transition::Signs));
        assert_eq!(ask(was, (is, 1), other, held), Err(not_these));
        assert_eq!(ask(was, (is, 1), own, held), Ok(Transition::InHold));
    }
    let both = ask(&two_nsec3, (&one, 2), one_key, served);
    assert_eq!(both, Err(Refusal::DenialNotServed));
    let version = ask(&two_nsec3, (&one, 1), one_key, served);
    assert_eq!(version, Ok(Transition::LaterDays));
}

/// A refusal of another form names each value that a signed zone keeps, because the user has to put
/// back the one that changed.
#[test]
fn a_refusal_of_another_form_names_each_value() {
    for refusal in [Refusal::OtherForm, Refusal::DenialNotServed] {
        let said = refusal.says(&id("a"), &Name::from_text("a.test").unwrap());
        for value in ["algorithm", "split_keys", "denial"] {
            assert!(said.contains(value), "{value}: {said}");
        }
    }
}
