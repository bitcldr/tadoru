//! What the servers of a zone and of its parent show, and the word that each answer gets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{Algorithm, DigestType, Dnskey, Ds, Serial};
use signer::KeyRole::{Csk, Ksk, Zsk};
use signer::RolloverState::{Active, Incoming, Outgoing};
use signer::{
    DsError, DsKeys, DsSet, Finding, KeyFile, KeyMode, KeysSeen, Lengths, Missing, ParentEvidence,
    ParentSeen, ParentServerSeen, SeenServers, SigningAlgorithm, SoaSeen, Word, ZoneAnswers,
};
use support::{apex, ed25519, ed25519_file, hex, p256, stored};

const DAY: Duration = Duration::from_secs(86_400);
/// The serial of the version that brought the step.
const N: Serial = Serial::new(20);

fn at(number: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, number], 53))
}

fn key(file: &KeyFile, number: usize) -> Dnskey<'static> {
    file.keys()[number].key().dnskey().clone()
}

/// The keys 0 and 1 are the KSK, or the CSK, that goes and the one that comes.
fn ksk() -> KeyFile {
    ed25519_file(
        KeyMode::KskZsk,
        &[(Ksk, Active), (Ksk, Incoming), (Zsk, Active)],
    )
    .unwrap()
}

fn csk() -> KeyFile {
    ed25519_file(KeyMode::Csk, &[(Csk, Active), (Csk, Incoming)]).unwrap()
}

/// A ZSK rollover after its second step: key 1 is the old ZSK.
fn zsk_replaced() -> KeyFile {
    ed25519_file(
        KeyMode::KskZsk,
        &[(Ksk, Active), (Zsk, Outgoing), (Zsk, Active)],
    )
    .unwrap()
}

/// The answers of a server with the keys `keys`, signed by `sign_keys`, and `rest` over the rest.
fn shown(file: &KeyFile, keys: &[usize], sign_keys: &[usize], rest: &[usize]) -> ZoneAnswers {
    let of = |list: &[usize]| list.iter().map(|at| key(file, *at)).collect::<Vec<_>>();
    let soa = Some(SoaSeen {
        serial: N,
        signed_by: of(rest),
    });
    ZoneAnswers {
        keys: Some(KeysSeen {
            keys: of(keys),
            signed_by: of(sign_keys),
        }),
        denial_signed_by: Some(of(rest)),
        soa: [soa.clone(), soa],
        has_spoken: true,
    }
}

fn all<T>(servers: Vec<T>) -> SeenServers<T> {
    SeenServers {
        is_listed: true,
        is_ended: true,
        servers: (1..).map(at).zip(servers).collect(),
    }
}

fn found(word: Word, missing: &[Missing]) -> Finding {
    Finding {
        word,
        missing: missing.to_vec(),
    }
}

fn confirms() -> Finding {
    found(Word::Confirms, &[])
}

/// What one server that shows `shown` gives, for the keys and for the signatures.
fn both(file: &KeyFile, shown: ZoneAnswers) -> (Finding, Finding) {
    let seen = all(vec![shown]);
    (
        seen.shows_keys(file, N, &[]),
        seen.shows_signatures(file, N, &[]),
    )
}

/// Break: take the keys of one role for those that sign, in the place of `signs`.
#[test]
fn the_content_of_the_step_confirms_for_each_kind() {
    let cases = [
        (ksk(), shown(&ksk(), &[2, 1, 0], &[1, 0], &[2])),
        (csk(), shown(&csk(), &[0, 1], &[0, 1], &[0, 1])),
        (
            zsk_replaced(),
            shown(&zsk_replaced(), &[0, 1, 2], &[0], &[2]),
        ),
    ];
    for (file, shown) in cases {
        assert_eq!(both(&file, shown), (confirms(), confirms()), "{file:?}");
    }
}

/// The new ZSK signs nothing, and each server needs it in the set before it signs. Break: ask for the
/// keys that sign alone.
#[test]
fn a_new_zsk_is_in_the_set_before_it_signs() {
    let states = [(Ksk, Active), (Zsk, Active), (Zsk, Incoming)];
    let file = ed25519_file(KeyMode::KskZsk, &states).unwrap();
    let good = shown(&file, &[0, 1, 2], &[0], &[1]);
    assert_eq!(both(&file, good), (confirms(), confirms()));
    let old = shown(&file, &[0, 1], &[0], &[1]);
    let other = found(Word::OldAgain, &[Missing::OtherKeys(at(1))]);
    assert_eq!(both(&file, old), (other, confirms()));
    let early = shown(&file, &[0, 1, 2], &[0], &[2]);
    let other = found(Word::OldAgain, &[Missing::OtherSigner(at(1))]);
    assert_eq!(both(&file, early), (confirms(), other));
}

/// A zone that changes in each look does not confirm, and the first look with no change does.
#[test]
fn a_zone_that_changes_in_each_look_confirms_once_it_rests() {
    let file = csk();
    let changing = found(Word::Silent, &[Missing::Changing(at(1))]);
    for (serials, expected) in [
        ([20, 21], &changing),
        ([21, 24], &changing),
        ([24, 25], &changing),
        ([25, 25], &confirms()),
    ] {
        let mut shown = shown(&file, &[0, 1], &[0, 1], &[0, 1]);
        for (soa, serial) in shown.soa.iter_mut().zip(serials) {
            soa.as_mut().unwrap().serial = Serial::new(serial);
        }
        let seen = all(vec![shown]);
        assert_eq!(
            seen.shows_keys(&file, N, &[at(1)]),
            *expected,
            "{serials:?}"
        );
        assert_eq!(
            seen.shows_signatures(&file, N, &[at(1)]),
            *expected,
            "{serials:?}"
        );
    }
}

/// Break: compare the serial with `!=`, or leave the comparison out.
#[test]
fn a_serial_before_the_step_is_old_content() {
    let file = csk();
    let behind = found(Word::OldAgain, &[Missing::Behind(at(1))]);
    for (serials, expected) in [
        ([20, 20], confirms()),
        ([21, 21], confirms()),
        ([20 + (1 << 31) - 1; 2], confirms()),
        // No order, so it proves nothing.
        ([20 + (1 << 31); 2], behind.clone()),
        ([19, 19], behind.clone()),
        ([u32::MAX, u32::MAX], behind.clone()),
        ([19, 20], behind.clone()),
        ([20, 19], behind),
        ([20, 21], found(Word::Silent, &[Missing::Changing(at(1))])),
    ] {
        let mut shown = shown(&file, &[0, 1], &[0, 1], &[0, 1]);
        for (soa, serial) in shown.soa.iter_mut().zip(serials) {
            soa.as_mut().unwrap().serial = Serial::new(serial);
        }
        let both = both(&file, shown);
        assert_eq!(both, (expected.clone(), expected), "{serials:?}");
    }
}

/// Break: ask the serial alone, or take a set that holds the wanted keys and more.
#[test]
fn another_dnskey_set_is_old_content() {
    let file = ksk();
    let other = found(Word::OldAgain, &[Missing::OtherKeys(at(1))]);
    for keys in [&[0, 2][..], &[1, 2], &[]] {
        let shown = shown(&file, keys, &[0, 1], &[2]);
        assert_eq!(both(&file, shown), (other.clone(), confirms()), "{keys:?}");
    }
    let mut more = shown(&file, &[0, 1, 2], &[0, 1], &[2]);
    more.keys.as_mut().unwrap().keys.push(key(&csk_of(9), 0));
    assert_eq!(both(&file, more), (other, confirms()));
}

/// A file of one CSK, the Ed25519 key `number`.
fn csk_of(number: u32) -> KeyFile {
    let algorithm = SigningAlgorithm::Ed25519;
    let key = stored(algorithm, Csk, Active, &ed25519(number));
    KeyFile::new(1, &apex("example.org."), algorithm, KeyMode::Csk, vec![key]).unwrap()
}

/// A server can have the new set with a signature of the old key alone. Then a DS of the new key
/// proves nothing there. Break: leave the signers out.
#[test]
fn a_dnskey_set_needs_each_of_its_signers() {
    let other = found(Word::OldAgain, &[Missing::OtherSigner(at(1))]);
    for (file, keys, rest) in [(ksk(), &[0, 1, 2][..], &[2][..]), (csk(), &[0, 1], &[0, 1])] {
        for signers in [&[0][..], &[1], &[]] {
            let shown = shown(&file, keys, signers, rest);
            assert_eq!(
                both(&file, shown),
                (other.clone(), confirms()),
                "{signers:?}"
            );
        }
    }
    // The ZSK signs the set too.
    let more = shown(&ksk(), &[0, 1, 2], &[0, 1, 2], &[2]);
    assert_eq!(both(&ksk(), more), (other, confirms()));
}

/// Break: leave one of the three answers out.
#[test]
fn each_signature_of_the_apex_is_judged() {
    let other = found(Word::OldAgain, &[Missing::OtherSigner(at(1))]);
    let expected = (confirms(), other);
    let file = zsk_replaced();
    let good = shown(&file, &[0, 1, 2], &[0], &[2]);
    for signers in [
        vec![key(&file, 1)],
        vec![key(&file, 1), key(&file, 2)],
        vec![],
    ] {
        for place in 0..3 {
            let mut shown = good.clone();
            match place {
                0 => shown.soa[0].as_mut().unwrap().signed_by = signers.clone(),
                1 => shown.soa[1].as_mut().unwrap().signed_by = signers.clone(),
                _ => shown.denial_signed_by = Some(signers.clone()),
            }
            assert_eq!(both(&file, shown), expected, "{place} {signers:?}");
        }
    }
    // A CSK rollover needs both signatures, because a cache can hold a record with the old one.
    let one = shown(&csk(), &[0, 1], &[0, 1], &[1]);
    assert_eq!(both(&csk(), one), expected);
}

/// Old content that was seen wins against two serials in one look.
#[test]
fn a_server_that_changes_in_a_look_keeps_its_old_content() {
    let file = zsk_replaced();
    let mut shown = shown(&file, &[0, 1, 2], &[0], &[2]);
    shown.soa[1] = Some(SoaSeen {
        serial: Serial::new(21),
        signed_by: vec![key(&file, 1)],
    });
    let (keys, rest) = both(&file, shown);
    assert_eq!(keys, found(Word::Silent, &[Missing::Changing(at(1))]));
    assert_eq!(rest, found(Word::OldAgain, &[Missing::OtherSigner(at(1))]));
}

/// An answer that did not come takes nothing away from one that shows old content, and a person can
/// fill it only where the server says nothing at all. Breaks: judge the whole server as silent, or let
/// the person fill an old answer.
#[test]
fn a_missing_answer_hides_no_old_one() {
    let file = zsk_replaced();
    let good = shown(&file, &[0, 1, 2], &[0], &[2]);
    let silent = found(Word::Silent, &[Missing::Silent(at(1))]);
    let part = found(Word::Silent, &[Missing::Unjudged(at(1))]);
    let judged = |answers: &ZoneAnswers, current: &[SocketAddr]| {
        let seen = all(vec![answers.clone()]);
        let rest = seen.shows_signatures(&file, N, current);
        (seen.shows_keys(&file, N, current), rest)
    };
    let without: [(fn(&mut ZoneAnswers), _); 5] = [
        (|answers| answers.keys = None, (part.clone(), confirms())),
        (
            |answers| answers.denial_signed_by = None,
            (confirms(), part.clone()),
        ),
        (
            |answers| answers.soa[0] = None,
            (part.clone(), part.clone()),
        ),
        (
            |answers| answers.soa[1] = None,
            (part.clone(), part.clone()),
        ),
        (
            |answers| *answers = ZoneAnswers::default(),
            (silent.clone(), silent.clone()),
        ),
    ];
    for (number, (take, expected)) in without.iter().enumerate() {
        let mut answers = good.clone();
        take(&mut answers);
        assert_eq!(judged(&answers, &[]), *expected, "{number}");
        // A person speaks for a server that says nothing at all.
        let stated = match answers == ZoneAnswers::default() {
            true => (confirms(), confirms()),
            false => expected.clone(),
        };
        assert_eq!(judged(&answers, &[at(1)]), stated, "{number}");
    }

    // The old ZSK signs the one answer that came.
    let old = SoaSeen {
        serial: N,
        signed_by: vec![key(&file, 1)],
    };
    let signer = found(Word::OldAgain, &[Missing::OtherSigner(at(1))]);
    for place in 0..2 {
        let mut answers = ZoneAnswers::default();
        answers.soa[place] = Some(old.clone());
        assert_eq!(judged(&answers, &[]), (part.clone(), signer.clone()));
        assert_eq!(judged(&answers, &[at(1)]), (part.clone(), signer.clone()));
    }
    let answers = ZoneAnswers {
        denial_signed_by: Some(old.signed_by.clone()),
        ..ZoneAnswers::default()
    };
    assert_eq!(judged(&answers, &[]), (part.clone(), signer));
    let answers = ZoneAnswers {
        keys: shown(&file, &[0, 1], &[0], &[]).keys,
        ..ZoneAnswers::default()
    };
    let keys = found(Word::OldAgain, &[Missing::OtherKeys(at(1))]);
    assert_eq!(judged(&answers, &[at(1)]), (keys, part.clone()));
    let behind = found(Word::OldAgain, &[Missing::Behind(at(1))]);
    let serial = Serial::new(19);
    let mut answers = ZoneAnswers::default();
    answers.soa[0] = Some(SoaSeen { serial, ..old });
    assert_eq!(judged(&answers, &[at(1)]), (behind.clone(), behind));

    // Two serials are two copies, and a person who speaks of one copy says nothing of them.
    let mut answers = good;
    answers.keys = None;
    answers.soa[1].as_mut().unwrap().serial = Serial::new(21);
    let changing = found(Word::Silent, &[Missing::Changing(at(1))]);
    assert_eq!(judged(&answers, &[at(1)]), (changing.clone(), changing));
}

/// Break: take the word of the first server, or let an unknown list hide what one server shows.
#[test]
fn the_worst_server_gives_the_word_of_the_zone() {
    let file = csk();
    let good = || shown(&file, &[0, 1], &[0, 1], &[0, 1]);
    let old = || shown(&file, &[0], &[0], &[0]);
    let silent = ZoneAnswers::default;
    let judged = |seen: &SeenServers<ZoneAnswers>, current: &[SocketAddr]| {
        seen.shows_keys(&file, N, current)
    };

    assert_eq!(judged(&all(vec![good(), good()]), &[]), confirms());
    let one = all(vec![good(), silent()]);
    assert_eq!(
        judged(&one, &[]),
        found(Word::Silent, &[Missing::Silent(at(2))])
    );
    assert_eq!(
        judged(&one, &[at(1)]),
        found(Word::Silent, &[Missing::Silent(at(2))])
    );
    assert_eq!(judged(&one, &[at(2)]), confirms());

    let mut three = all(vec![silent(), old(), good()]);
    let mut missing = vec![Missing::Silent(at(1)), Missing::OtherKeys(at(2))];
    assert_eq!(judged(&three, &[]), found(Word::OldAgain, &missing));
    // A stated fact never wins against an answer.
    assert_eq!(
        judged(&three, &[at(1), at(2)]),
        found(Word::OldAgain, &missing[1..])
    );
    three.is_listed = false;
    missing.insert(0, Missing::Servers);
    assert_eq!(judged(&three, &[]), found(Word::OldAgain, &missing));

    // A list that is whole with a look that did not end names the look alone.
    let mut open = all(vec![good()]);
    open.is_ended = false;
    let expected = found(Word::Silent, &[Missing::NotEnded]);
    assert_eq!(judged(&open, &[at(1)]), expected);

    for whole in [true, false] {
        let servers = match whole {
            true => vec![],
            false => vec![(at(1), good())],
        };
        let seen = SeenServers {
            is_listed: whole,
            is_ended: true,
            servers,
        };
        assert_eq!(
            judged(&seen, &[at(1)]),
            found(Word::Silent, &[Missing::Servers])
        );
        assert_eq!(seen.shows_signatures(&file, N, &[at(1)]).word, Word::Silent);
    }
}

/// The DS with the digest type `digest` of the key `number`, whose digest is not that of the key
/// where the type is one that nobody here computes.
fn ds(file: &KeyFile, number: usize, digest: DigestType) -> Ds<'static> {
    let made = file.keys()[number].key().ds(file.apex()).unwrap();
    let mut input = Vec::new();
    file.apex().write_canonical(&mut input);
    let data = dns_proto::RData::Dnskey(key(file, number));
    data.write_canonical(&mut input).unwrap();
    let octets = match digest {
        DigestType::SHA1 => digest_of(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &input),
        DigestType::SHA256 => digest_of(&ring::digest::SHA256, &input),
        DigestType::SHA384 => digest_of(&ring::digest::SHA384, &input),
        _ => vec![7; 32],
    };
    Ds::new(made.key_tag(), made.algorithm(), digest, octets)
}

fn digest_of(algorithm: &'static ring::digest::Algorithm, data: &[u8]) -> Vec<u8> {
    ring::digest::digest(algorithm, data).as_ref().to_vec()
}

fn names(set: Vec<Ds<'static>>) -> ParentServerSeen {
    ParentServerSeen::Names(DsSet::new(set).unwrap())
}

fn parent(servers: Vec<ParentServerSeen>) -> ParentSeen {
    ParentSeen {
        now: all(servers),
        largest_ttl: None,
        is_ttl_unknown: false,
    }
}

/// The key 0 goes and the key 1 stays.
fn keys(file: &KeyFile) -> DsKeys {
    DsKeys::new(file, &file.keys()[0], &file.keys()[1]).unwrap()
}

/// The word for one server with `set`, with no stated fact and with one.
fn one_set(file: &KeyFile, set: &[Ds<'static>]) -> [Finding; 2] {
    let seen = parent(vec![names(set.to_vec())]);
    [false, true].map(|stated| seen.left(&keys(file), stated))
}

const SM3: DigestType = DigestType::SM3;
const SHA1: DigestType = DigestType::SHA1;
const SHA256: DigestType = DigestType::SHA256;
const SHA384: DigestType = DigestType::SHA384;

/// Each row of the table. Breaks: leave a digest type out of `DsDigest::ALL`, take one type that
/// names the key as enough, or let a stated fact win against the key that goes.
#[test]
fn each_ds_set_gets_its_word() {
    let file = csk();
    let (old, new) = (|of| ds(&file, 0, of), |of| ds(&file, 1, of));
    let other = |of| ds(&csk_of(9), 0, of);
    let word = |word, missing: fn(SocketAddr) -> Missing| found(word, &[missing(at(1))]);
    let leaving = || word(Word::OldAgain, Missing::ParentNamesLeaving);
    let neither = || word(Word::Silent, Missing::ParentNamesNeither);
    let unread = |of| word(of, Missing::ParentUnreadDigest);

    for (set, plain, stated) in [
        // The key that stays, with each type.
        (vec![new(SHA256)], confirms(), confirms()),
        (vec![new(SHA1)], confirms(), confirms()),
        (vec![new(SHA384)], confirms(), confirms()),
        (
            vec![new(SHA1), new(SHA256), new(SHA384)],
            confirms(),
            confirms(),
        ),
        // The key that goes, with each type and beside the right one.
        (vec![old(SHA256)], leaving(), leaving()),
        (vec![old(SHA1), new(SHA256)], leaving(), leaving()),
        (vec![old(SHA384), new(SHA256)], leaving(), leaving()),
        (vec![old(SHA256), new(SHA256)], leaving(), leaving()),
        (
            vec![old(SHA256), new(SHA256), new(SM3)],
            leaving(),
            leaving(),
        ),
        // Another key alone, beside the right one with the same type, and with a type of its own.
        (vec![other(SHA256)], neither(), neither()),
        (vec![other(SHA256), new(SHA256)], confirms(), confirms()),
        (vec![other(SHA384), new(SHA256)], neither(), neither()),
        (vec![other(SM3)], neither(), neither()),
        (vec![other(SM3), new(SHA256)], confirms(), confirms()),
        // A type that nobody here computes.
        (
            vec![old(SM3)],
            unread(Word::OldAgain),
            unread(Word::OldAgain),
        ),
        (
            vec![old(SM3), new(SHA256)],
            unread(Word::OldAgain),
            unread(Word::OldAgain),
        ),
        // The statement cannot say which one is of the key that goes.
        (
            vec![old(SM3), new(SM3)],
            unread(Word::OldAgain),
            unread(Word::OldAgain),
        ),
        (vec![other(SM3), new(SM3)], neither(), neither()),
        (
            vec![old(SM3), other(SHA256)],
            unread(Word::OldAgain),
            unread(Word::OldAgain),
        ),
        (vec![new(SM3)], unread(Word::Silent), confirms()),
        (vec![new(SM3), new(SHA256)], confirms(), confirms()),
        (vec![new(SM3), other(SHA256)], neither(), neither()),
    ] {
        assert_eq!(one_set(&file, &set), [plain, stated], "{set:?}");
    }
}

/// A validator that compares the tag and the algorithm first never uses such a DS. Break: compare
/// the digest alone.
#[test]
fn a_ds_with_one_wrong_field_is_of_no_key() {
    let file = csk();
    let neither = found(Word::Silent, &[Missing::ParentNamesNeither(at(1))]);
    for number in [0, 1] {
        let good = ds(&file, number, SHA256);
        let (tag, algorithm) = (good.key_tag(), good.algorithm());
        let digest = good.digest().to_vec();
        for wrong in [
            Ds::new(tag ^ 1, algorithm, SHA256, digest.clone()),
            Ds::new(tag, Algorithm::RSASHA256, SHA256, digest.clone()),
            Ds::new(tag, algorithm, SHA256, vec![7; 32]),
            Ds::new(tag, algorithm, SHA256, digest[..31].to_vec()),
            Ds::new(tag, algorithm, SHA384, digest.clone()),
        ] {
            let set = [wrong.clone()];
            assert_eq!(
                one_set(&file, &set),
                [neither.clone(), neither.clone()],
                "{wrong:?}"
            );
        }
        let unread = Ds::new(tag, Algorithm::RSASHA256, SM3, digest);
        assert_eq!(
            one_set(&file, &[unread]),
            [neither.clone(), neither.clone()]
        );
    }
}

/// Two Ed25519 keys with one key tag, as an import can bring them.
fn one_tag() -> KeyFile {
    let algorithm = SigningAlgorithm::Ed25519;
    let mut seen = HashMap::new();
    let (first, second) = (1..)
        .find_map(|number| {
            let tag = csk_of(number).keys()[0].key().dnskey().key_tag();
            seen.insert(tag, number).map(|before| (before, number))
        })
        .unwrap();
    let list = [(first, Active), (second, Incoming)]
        .map(|(number, state)| stored(algorithm, Csk, state, &ed25519(number)));
    KeyFile::new(
        1,
        &apex("example.org."),
        algorithm,
        KeyMode::Csk,
        list.into(),
    )
    .unwrap()
}

/// Break: name a DS by its tag.
#[test]
fn two_keys_with_one_tag_are_told_apart() {
    let file = one_tag();
    let tags = [0, 1].map(|number| key(&file, number).key_tag());
    assert_eq!(tags[0], tags[1]);
    let leaving = found(Word::OldAgain, &[Missing::ParentNamesLeaving(at(1))]);
    let unread = found(Word::OldAgain, &[Missing::ParentUnreadDigest(at(1))]);
    for of in [SHA1, SHA256, SHA384] {
        assert_eq!(
            one_set(&file, &[ds(&file, 1, of)]),
            [confirms(), confirms()]
        );
        assert_eq!(
            one_set(&file, &[ds(&file, 0, of)]),
            [leaving.clone(), leaving.clone()]
        );
    }
    // It can be of either key, so a person says of which one.
    assert_eq!(one_set(&file, &[ds(&file, 1, SM3)]), [unread, confirms()]);

    let mut shown = shown(&file, &[0, 1], &[0, 1], &[0, 1]);
    shown.keys.as_mut().unwrap().signed_by.pop();
    let other = found(Word::OldAgain, &[Missing::OtherSigner(at(1))]);
    assert_eq!(both(&file, shown), (other, confirms()));
}

/// One server of the parent that is against a statement takes it from each other one, and the page then offers no
/// statement. Silence, no DS at all and a DS that can be of either key leave it. An answer that nobody judged is
/// against nothing, and no person can state something while it is there.
/// Breaks: an unread DS of the key that goes leaves the statement. It takes it from its own server alone. Too many
/// records read as silence.
#[test]
fn a_server_against_a_statement_takes_it_from_each_one() {
    use ParentServerSeen::{Absent, Silent, TooMany, Unjudged};
    let (file, twins) = (csk(), one_tag());
    let set = |file: &KeyFile, of: &[(usize, DigestType)]| {
        names(
            of.iter()
                .map(|(key, digest)| ds(file, *key, *digest))
                .collect(),
        )
    };
    let other = names(vec![ds(&csk_of(9), 0, SHA256)]);
    for (file, server, is_against, can_be_stated) in [
        (&file, set(&file, &[(1, SHA256)]), false, true),
        (&file, set(&file, &[(1, SM3)]), false, true),
        (&file, Absent, false, true),
        (&file, set(&file, &[(0, SM3), (1, SHA256)]), true, false),
        (&file, set(&file, &[(0, SHA256), (1, SHA256)]), true, false),
        (&file, other, true, false),
        (&file, TooMany, true, false),
        (&file, Unjudged, false, false),
        (&twins, set(&twins, &[(1, SM3), (1, SHA256)]), false, true),
        (&twins, set(&twins, &[(0, SHA384)]), true, false),
    ] {
        let mut seen = parent(vec![Silent, server]);
        let of = keys(file);
        assert_eq!(seen.is_against_statement(&of), is_against, "{seen:?}");
        assert_eq!(seen.can_be_stated(&of), can_be_stated, "{seen:?}");
        let is_open = seen
            .left(&of, true)
            .missing
            .contains(&Missing::ParentSilent(at(1)));
        assert_eq!(is_open, is_against, "{seen:?}");
        seen.now.is_ended = false;
        assert!(!seen.can_be_stated(&of), "{seen:?}");
    }
}

/// Break: let one silent server, or a list that is not whole, hide the DS that another one shows.
#[test]
fn the_worst_server_gives_the_word_of_the_parent() {
    use ParentServerSeen::{Absent, AbsentUnsigned, Silent};
    let file = ksk();
    let of = keys(&file);
    let new = || names(vec![ds(&file, 1, SHA256)]);
    let old = || names(vec![ds(&file, 0, SHA256)]);
    let silent = |number| Missing::ParentSilent(at(number));
    let leaving = |number| Missing::ParentNamesLeaving(at(number));

    for (servers, plain, stated) in [
        (vec![new(), new()], confirms(), confirms()),
        (vec![Absent, Absent], confirms(), confirms()),
        (vec![AbsentUnsigned], confirms(), confirms()),
        // No cache gets a DS of the key that goes from either one.
        (vec![new(), Absent], confirms(), confirms()),
        (
            vec![new(), Silent],
            found(Word::Silent, &[silent(2)]),
            confirms(),
        ),
        (
            vec![Silent, Silent],
            found(Word::Silent, &[silent(1), silent(2)]),
            confirms(),
        ),
        (
            vec![old(), Silent, new()],
            found(Word::OldAgain, &[leaving(1), silent(2)]),
            found(Word::OldAgain, &[leaving(1), silent(2)]),
        ),
        (
            vec![Silent, old()],
            found(Word::OldAgain, &[silent(1), leaving(2)]),
            found(Word::OldAgain, &[silent(1), leaving(2)]),
        ),
    ] {
        let mut seen = parent(servers);
        assert_eq!(seen.left(&of, false), plain, "{seen:?}");
        assert_eq!(seen.left(&of, true), stated, "{seen:?}");
        seen.now.is_listed = false;
        let mut part = plain.clone();
        part.word = plain.word.max(Word::Silent);
        part.missing.insert(0, Missing::ParentServers);
        assert_eq!(seen.left(&of, false), part, "{seen:?}");
        // A word that a server is against counts for nothing.
        let held = if stated == confirms() { &stated } else { &part };
        assert_eq!(&seen.left(&of, true), held, "{seen:?}");
        // No word of a person counts for a look that did not end.
        seen.now.is_listed = true;
        seen.now.is_ended = false;
        for (is_stated, usual) in [(false, plain), (true, stated)] {
            let mut open = usual;
            open.word = open.word.max(Word::Silent);
            open.missing.insert(0, Missing::ParentNotEnded);
            assert_eq!(seen.left(&of, is_stated), open, "{seen:?}");
        }
    }
    let none = parent(vec![]);
    let servers = found(Word::Silent, &[Missing::ParentServers]);
    assert_eq!(none.left(&of, false), servers);
    assert_eq!(none.left(&of, true), confirms());
}

/// Break: take the answer of the first server for all.
#[test]
fn the_parent_as_a_whole_says_what_all_its_servers_say() {
    use ParentServerSeen::{Absent, AbsentUnsigned, Silent};
    let file = csk();
    let (one, two) = (ds(&file, 0, SHA256), ds(&file, 1, SHA256));
    let pair = DsSet::new(vec![one.clone(), two.clone()]).unwrap();
    for (servers, expected) in [
        (vec![], ParentEvidence::Unknown),
        (vec![Silent], ParentEvidence::Unknown),
        (vec![Absent, Absent], ParentEvidence::Absent),
        (vec![AbsentUnsigned], ParentEvidence::AbsentUnsigned),
        (vec![Absent, AbsentUnsigned], ParentEvidence::Unknown),
        (vec![Absent, Silent], ParentEvidence::Unknown),
        (
            vec![names(vec![one.clone()]), Absent],
            ParentEvidence::Unknown,
        ),
        (
            vec![names(vec![one.clone()]), names(vec![two.clone()])],
            ParentEvidence::Unknown,
        ),
        // The order of the records says nothing.
        (
            vec![
                names(vec![one.clone(), two.clone()]),
                names(vec![two, one.clone(), one]),
            ],
            ParentEvidence::Names(pair),
        ),
    ] {
        let mut seen = parent(servers);
        assert_eq!(seen.evidence(), expected, "{seen:?}");
        seen.now.is_listed = false;
        assert_eq!(seen.evidence(), ParentEvidence::Unknown);
    }
    assert_eq!(DsSet::new(vec![]), None);
}

/// The values are those of an independent program over the key of RFC 6605 section 6.1, and the
/// one with SHA-256 stands in the RFC. Break: swap two digests in `crypto.rs`.
#[test]
fn a_ds_of_each_type_is_found() {
    let algorithm = SigningAlgorithm::EcdsaP256Sha256;
    let list = vec![
        stored(algorithm, Csk, Active, &p256()),
        signer::StoredKey::generate(signer::NewKeyAlgorithm::EcdsaP256Sha256, Csk, Incoming)
            .unwrap(),
    ];
    let file = KeyFile::new(1, &apex("Example.NET."), algorithm, KeyMode::Csk, list).unwrap();
    let leaving = found(Word::OldAgain, &[Missing::ParentNamesLeaving(at(1))]);
    for (of, digest) in [
        (SHA1, "0a2548cae6e93218f225029af1aa3dcc09a4a889"),
        (
            SHA256,
            "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17",
        ),
        (
            SHA384,
            "3be4b980b34443e569255f4a347d4c8e8e18de755fb8072d7b355c44c56b50a6\
             1e8050ae636041b9664a04f05aef2680",
        ),
    ] {
        let set = [Ds::new(55648, Algorithm::new(13), of, hex(digest))];
        assert_eq!(
            one_set(&file, &set),
            [leaving.clone(), leaving.clone()],
            "{of:?}"
        );
    }
}

/// A ZSK signs no DNSKEY set, so no DS names it.
#[test]
fn a_zsk_has_no_ds_to_compare() {
    let file = ksk();
    let [ksk, zsk] = [&file.keys()[0], &file.keys()[2]];
    for (leaving, staying) in [(zsk, ksk), (ksk, zsk)] {
        let made = DsKeys::new(&file, leaving, staying);
        assert_eq!(made.unwrap_err(), DsError::ZoneSigningKey);
    }
}

/// Breaks: let a small TTL shorten the wait, or leave the time of a stale answer out.
#[test]
fn a_larger_ttl_of_a_ds_makes_the_wait_longer() {
    let lengths = Lengths::default();
    assert_eq!(lengths.dnskey, 3 * DAY + Duration::from_secs(3600));
    assert_eq!(lengths.signature, 7 * DAY);
    let days = |days: u32| Some(days * 86_400);
    for (ttl, expected) in [
        (None, 7 * DAY),
        (Some(0), 7 * DAY),
        (Some(60), 7 * DAY),
        (days(4), 7 * DAY),
        (days(4).map(|ttl| ttl + 1), 7 * DAY + Duration::from_secs(1)),
        (days(7), 10 * DAY),
        (
            Some(u32::MAX),
            3 * DAY + Duration::from_secs(u32::MAX.into()),
        ),
    ] {
        assert_eq!(lengths.ds_after(ttl, false), expected, "{ttl:?}");
    }
}
