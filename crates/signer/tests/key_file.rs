//! The key file: its text, what the reader refuses, and what it shows.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;

use signer::KeyRole::{Csk, Ksk, Zsk};
use signer::RolloverState::{Active, Incoming, Outgoing};
use signer::{
    KeyError, KeyFile, KeyFileError, KeyFileId, KeyFileVerdict, KeyMode, KeyRole, KeySetError,
    NewKeyAlgorithm, RolloverState, SigningAlgorithm, StoredKey, WriteError,
};
use support::{apex, ed25519, ed25519_file, p256, rsa_key, stored, text};

const RSA: SigningAlgorithm = SigningAlgorithm::RsaSha256;
const P256: SigningAlgorithm = SigningAlgorithm::EcdsaP256Sha256;
const ED25519: SigningAlgorithm = SigningAlgorithm::Ed25519;

/// The file of one P-256 key, octet for octet.
const GOLDEN: &str = concat!(
    "version = 1\n",
    "revision = 7\n",
    "apex = \"example.org.\"\n",
    "algorithm = \"ecdsap256sha256\"\n",
    "mode = \"csk\"\n",
    "keys = 1\n",
    "\n",
    "[[key]]\n",
    "tag = 55648\n",
    "role = \"csk\"\n",
    "state = \"active\"\n",
    "private = \"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGU6SnQ/Ou+xC5Rum",
    "uIUIuJZteXT2z0O/ok1s38Et6mShRANCAAQaiMiGFdQ3+7i/nhlCoZKfKFYnBq5s",
    "K9OZ57G/ttHp51uStKpCkXrhxhtwHvA1w/574wCcuv5aL3ExbJAtzw0A",
    "\"\n",
);

fn read(text: &str) -> Result<KeyFile, KeyFileError> {
    KeyFile::read_from(&apex("example.org."), &mut text.as_bytes())
}

fn refusal(text: &str) -> KeyFileError {
    read(text).expect_err(text)
}

/// The file of one P-256 key that signs alone.
fn one() -> KeyFile {
    let key = stored(P256, Csk, Active, &p256());
    KeyFile::new(7, &apex("example.org."), P256, KeyMode::Csk, vec![key]).unwrap()
}

/// `text` with one thing changed, which it has once.
fn with(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from}");
    text.replace(from, to)
}

/// Everything that a file says of its keys.
fn facts(file: &KeyFile) -> Vec<(Vec<u8>, u16, KeyRole, RolloverState)> {
    let fact = |key: &StoredKey| {
        let dnskey = key.key().dnskey();
        let public = dnskey.public_key().to_vec();
        (public, dnskey.key_tag(), key.key().role(), key.state())
    };
    file.keys().iter().map(fact).collect()
}

/// The text is fixed, and it is TOML. Break: another line, or a new field with no new version.
#[test]
fn the_text_of_a_file_is_fixed() {
    assert_eq!(text(&one()), GOLDEN);
    let table: toml::Table = GOLDEN.parse().unwrap();
    assert_eq!(table["apex"].as_str(), Some("example.org."));
    assert_eq!(table["key"].as_array().unwrap().len(), 1);
    // The digest of the text as `b3sum` gives it.
    assert_eq!(
        one().identity().octets(),
        blake3::hash(GOLDEN.as_bytes()).as_bytes()
    );
}

/// Break: write each state as `active`.
#[test]
fn a_file_reads_back_as_it_was() {
    let rsa = |name, role, state| stored(RSA, role, state, &rsa_key(name).pkcs8);
    let made = |algorithm: NewKeyAlgorithm, mode, keys: &[(KeyRole, RolloverState)]| {
        let make = |(role, state): &(KeyRole, RolloverState)| {
            StoredKey::generate(algorithm, *role, *state).unwrap()
        };
        let keys = keys.iter().map(make).collect();
        let apex = apex("example.org.");
        KeyFile::new(i64::MAX as u64, &apex, algorithm.into(), mode, keys).unwrap()
    };
    let p256 = NewKeyAlgorithm::EcdsaP256Sha256;
    let ed25519 = NewKeyAlgorithm::Ed25519;
    let split = KeyMode::KskZsk;
    for file in [
        made(p256, KeyMode::Csk, &[(Csk, Active)]),
        made(ed25519, KeyMode::Csk, &[(Csk, Active), (Csk, Incoming)]),
        made(p256, split, &[(Ksk, Active), (Zsk, Active)]),
        made(
            ed25519,
            split,
            &[(Zsk, Outgoing), (Ksk, Active), (Zsk, Active)],
        ),
        made(
            p256,
            split,
            &[
                (Ksk, Active),
                (Ksk, Incoming),
                (Zsk, Active),
                (Zsk, Incoming),
            ],
        ),
        KeyFile::new(
            1,
            &apex("example.org."),
            RSA,
            KeyMode::Csk,
            vec![rsa("rsa-2048", Csk, Active), rsa("rsa-4096", Csk, Incoming)],
        )
        .unwrap(),
    ] {
        let again = read(&text(&file)).unwrap();
        assert_eq!(facts(&again), facts(&file));
        assert_eq!(again.identity(), file.identity());
        assert_eq!(again.revision(), file.revision());
        assert_eq!(again.algorithm(), file.algorithm());
        assert_eq!(again.mode(), file.mode());
        assert_eq!(again.apex(), file.apex());
    }
}

/// The key of the file is one that loads, so a reader that does not compare the apex takes it or
/// finds another fault later. Break: do not compare the apex in the reader.
#[test]
fn a_file_of_another_zone_is_refused_before_a_key_is_decoded() {
    let broken = with(GOLDEN, "\"MIGHAgEA", "\"!!!!AgEA");
    let other = apex("example.net.");
    for text in [GOLDEN, &broken] {
        let refused = KeyFile::read_from(&other, &mut text.as_bytes()).unwrap_err();
        assert_eq!(refused, KeyFileError::OtherApex);
    }
    // The controls: the same file and the same fault, for the zone itself.
    assert!(read(GOLDEN).is_ok());
    assert_eq!(refusal(&broken), KeyFileError::NotTheForm);
    assert!(KeyFile::read_from(&apex("EXAMPLE.Org."), &mut GOLDEN.as_bytes()).is_ok());
}

/// The text of a name has escapes of its own, and TOML escapes them again. Break: write the name
/// with no TOML escape.
#[test]
fn an_apex_with_any_octet_is_toml_and_reads_back() {
    for name in [
        r"a\.b.example.",
        r#"a\"b.example."#,
        r"a\\b.example.",
        r"\000\195\010x.example.",
        r"a'b.\@\$\;\(.example.",
        ".",
    ] {
        let zone = apex(name);
        let key = stored(P256, Csk, Active, &p256());
        let file = KeyFile::new(1, &zone, P256, KeyMode::Csk, vec![key]).unwrap();
        let text = text(&file);
        let table: toml::Table = text.parse().unwrap();
        assert_eq!(apex(table["apex"].as_str().unwrap()), zone, "{name}");
        let again = KeyFile::read_from(&zone, &mut text.as_bytes()).unwrap();
        assert_eq!(again.apex(), &zone);
        // The quote and the dot inside a label are not the ones outside.
        assert_eq!(
            KeyFile::read_from(&apex("b.example."), &mut text.as_bytes()).unwrap_err(),
            KeyFileError::OtherApex
        );
    }
}

/// Break: no compare of the algorithms in `KeyFile::new`.
#[test]
fn a_list_with_two_algorithms_is_refused() {
    let keys = || {
        vec![
            stored(P256, Csk, Active, &p256()),
            stored(ED25519, Csk, Incoming, &ed25519(1)),
        ]
    };
    for algorithm in [P256, ED25519] {
        let made = KeyFile::new(1, &apex("example.org."), algorithm, KeyMode::Csk, keys());
        assert_eq!(made.unwrap_err(), KeySetError::Algorithm);
    }
}

/// Break: load each key as the algorithm that it has, and build the list with no compare.
#[test]
fn a_file_with_a_key_of_another_algorithm_is_refused() {
    let second = text(&ed25519_file(KeyMode::Csk, &[(Csk, Active)]).unwrap());
    let second = with(&second, "active", "incoming");
    let (_, entry) = second.split_once("\n\n").unwrap();
    let text = with(GOLDEN, "keys = 1", "keys = 2") + "\n" + entry;
    assert_eq!(refusal(&text), KeyFileError::Key(KeyError::NotLoaded));
}

/// Break: take the role from the flags, or do not compare the tag.
#[test]
fn the_role_is_from_the_file_and_the_tag_is_compared() {
    assert_eq!(read(GOLDEN).unwrap().keys()[0].key().role(), Csk);
    let other = with(GOLDEN, "tag = 55648", "tag = 55649");
    assert_eq!(refusal(&other), KeyFileError::Tag);

    // A KSK that was made a ZSK, and a ZSK that was made a KSK.
    let split = text(&ed25519_file(KeyMode::KskZsk, &[(Ksk, Active), (Zsk, Active)]).unwrap());
    let swapped = split
        .replace("\"ksk\"", "\"?\"")
        .replace("\"zsk\"", "\"ksk\"")
        .replace("\"?\"", "\"zsk\"");
    assert_eq!(refusal(&swapped), KeyFileError::Tag);
}

/// Each rule of the set, for a list and for a text. Break: each rule left out, one at a time.
#[test]
fn a_set_that_no_zone_has_is_refused() {
    use KeySetError::{Count, Role, State};
    let (csk, split) = (KeyMode::Csk, KeyMode::KskZsk);
    for (mode, keys, expected) in [
        (csk, vec![], Count),
        (csk, vec![(Csk, Active); 9], Count),
        (csk, vec![(Csk, Active), (Zsk, Active)], Role),
        (csk, vec![(Ksk, Active)], Role),
        (split, vec![(Csk, Active)], Role),
        (csk, vec![(Csk, Incoming)], State),
        (csk, vec![(Csk, Active), (Csk, Active)], State),
        (csk, vec![(Csk, Active), (Csk, Outgoing)], State),
        (
            csk,
            vec![(Csk, Active), (Csk, Incoming), (Csk, Incoming)],
            State,
        ),
        (split, vec![(Ksk, Active)], State),
        (split, vec![(Zsk, Active)], State),
        (
            split,
            vec![(Ksk, Active), (Ksk, Outgoing), (Zsk, Active)],
            State,
        ),
        (
            split,
            vec![
                (Ksk, Active),
                (Zsk, Active),
                (Zsk, Incoming),
                (Zsk, Outgoing),
            ],
            State,
        ),
    ] {
        assert_eq!(ed25519_file(mode, &keys).unwrap_err(), expected, "{keys:?}");
        let mode = if mode == csk { "csk" } else { "ksk-zsk" };
        let mut text = format!(
            "version = 1\nrevision = 7\napex = \"example.org.\"\nalgorithm = \"ed25519\"\n\
             mode = \"{mode}\"\nkeys = {}\n",
            keys.len()
        );
        // No key of this text loads, so the rule is seen before the keys.
        for (role, state) in &keys {
            let (role, state) = (format!("{role:?}"), format!("{state:?}"));
            text += &format!(
                "\n[[key]]\ntag = 1\nrole = \"{}\"\nstate = \"{}\"\nprivate = \"AAAA\"\n",
                role.to_lowercase(),
                state.to_lowercase()
            );
        }
        assert_eq!(refusal(&text), KeyFileError::Set(expected), "{text}");
    }
}

/// Break: take 0, or a number that TOML does not have.
#[test]
fn a_revision_is_a_positive_integer_of_toml() {
    let make = |revision| {
        let key = stored(P256, Csk, Active, &p256());
        KeyFile::new(
            revision,
            &apex("example.org."),
            P256,
            KeyMode::Csk,
            vec![key],
        )
        .err()
    };
    assert_eq!(make(1), None);
    assert_eq!(make(i64::MAX as u64), None);
    for revision in [0, i64::MAX as u64 + 1, u64::MAX] {
        assert_eq!(make(revision), Some(KeySetError::Revision));
        let text = with(GOLDEN, "revision = 7", &format!("revision = {revision}"));
        assert_eq!(refusal(&text), KeyFileError::Set(KeySetError::Revision));
    }
}

/// Break: compare the whole DNSKEY, whose flags differ for a KSK and a ZSK.
#[test]
fn one_key_twice_is_refused() {
    let split = |ksk, zsk| {
        let keys = vec![
            stored(ED25519, Ksk, Active, &ed25519(ksk)),
            stored(ED25519, Zsk, Active, &ed25519(zsk)),
        ];
        KeyFile::new(1, &apex("example.org."), ED25519, KeyMode::KskZsk, keys)
    };
    assert_eq!(split(1, 1).unwrap_err(), KeySetError::SameKey);
    assert!(split(1, 2).is_ok());
}

/// A tag has 16 bits, so two keys can share one. Break: refuse the second key of a tag.
#[test]
fn two_keys_can_share_a_tag() {
    let mut seen = HashMap::new();
    let (first, second) = (1..)
        .find_map(|number| {
            let key = stored(ED25519, Csk, Active, &ed25519(number));
            let other = seen.insert(key.key().dnskey().key_tag(), number)?;
            Some((other, number))
        })
        .unwrap();
    let keys = vec![
        stored(ED25519, Csk, Active, &ed25519(first)),
        stored(ED25519, Csk, Incoming, &ed25519(second)),
    ];
    let file = KeyFile::new(1, &apex("example.org."), ED25519, KeyMode::Csk, keys).unwrap();
    let again = read(&text(&file)).unwrap();
    assert_eq!(facts(&again), facts(&file));
    assert_eq!(facts(&again)[0].1, facts(&again)[1].1);
}

/// In step 2 of a ZSK rollover the new key signs in the place of the old one. Break: take a set
/// with two active keys of a role, or with none.
#[test]
fn both_changes_of_a_zsk_step_are_one_file() {
    let set = |old, new| {
        let mut keys = ed25519_file(
            KeyMode::KskZsk,
            &[(Ksk, Active), (Zsk, Active), (Zsk, Incoming)],
        )
        .unwrap()
        .into_keys();
        let last = keys.pop().unwrap().with_state(new);
        let first = keys.pop().unwrap().with_state(old);
        keys.extend([first, last]);
        KeyFile::new(8, &apex("example.org."), ED25519, KeyMode::KskZsk, keys)
    };
    assert_eq!(set(Active, Active).unwrap_err(), KeySetError::State);
    assert_eq!(set(Outgoing, Incoming).unwrap_err(), KeySetError::State);
    let step = set(Outgoing, Active).unwrap();
    let states: Vec<RolloverState> = step.keys().iter().map(StoredKey::state).collect();
    assert_eq!(states, [Active, Outgoing, Active]);
}

/// Late in a rollover the parent names the incoming key alone, and a start knows only the file.
/// Break: the active keys alone.
#[test]
fn a_parent_can_name_the_incoming_key() {
    let of = |mode, keys: &[(KeyRole, RolloverState)]| {
        let file = read(&text(&ed25519_file(mode, keys).unwrap())).unwrap();
        let can = |key: &StoredKey| {
            // Such a key has a DS.
            assert!(!key.can_have_a_ds() || key.key().ds(file.apex()).is_ok());
            key.can_have_a_ds()
        };
        file.keys().iter().map(can).collect::<Vec<bool>>()
    };
    assert_eq!(
        of(KeyMode::Csk, &[(Csk, Active), (Csk, Incoming)]),
        [true; 2]
    );
    assert_eq!(
        of(
            KeyMode::KskZsk,
            &[
                (Ksk, Active),
                (Ksk, Incoming),
                (Zsk, Active),
                (Zsk, Outgoing)
            ]
        ),
        [true, true, false, false]
    );

    // The DS set of the parent, taken from the incoming key before the restart.
    let keys = [(Ksk, Active), (Ksk, Incoming), (Zsk, Active)];
    let file = ed25519_file(KeyMode::KskZsk, &keys).unwrap();
    let ds = |key: &StoredKey| key.key().ds(&apex("example.org.")).unwrap();
    let parent = [ds(&file.keys()[1])];
    let file = read(&text(&file)).unwrap();
    let known: Vec<_> = (file.keys().iter())
        .filter(|key| key.can_have_a_ds())
        .map(ds)
        .collect();
    assert!(parent.iter().all(|named| known.contains(named)));
}

/// The cut after a whole active key, with the incoming one gone, leaves a legal set. Break: do not
/// compare the count of the keys.
#[test]
fn a_file_that_is_cut_is_refused_at_each_octet() {
    let two = text(&ed25519_file(KeyMode::Csk, &[(Csk, Active), (Csk, Incoming)]).unwrap());
    let at = two.rfind("\n[[key]]").unwrap();
    assert!(read(&with(&two[..at], "keys = 2", "keys = 1")).is_ok());
    assert_eq!(refusal(&two[..at]), KeyFileError::NotTheForm);
    for whole in [GOLDEN, &two] {
        for length in 0..whole.len() {
            assert_eq!(
                refusal(&whole[..length]),
                KeyFileError::NotTheForm,
                "{length}"
            );
        }
    }
}

/// Break: leave out the compare of the octets at the end of the reader.
#[test]
fn each_content_has_one_spelling() {
    for other in [
        with(GOLDEN, "revision = 7", "revision = 07"),
        with(GOLDEN, "revision = 7", "revision = +7"),
        with(GOLDEN, "tag = 55648", "tag = 055648"),
        with(GOLDEN, "keys = 1", "keys = 01"),
        with(GOLDEN, "revision = 7", "revision  = 7"),
        with(GOLDEN, "revision = 7", "revision = 7 # seven"),
        with(GOLDEN, "revision = 7\n", "revision = 7\r\n"),
        with(GOLDEN, "\"active\"", "'active'"),
        with(GOLDEN, "mode = \"csk\"\n", "mode = \"csk\"\nnote = \"x\"\n"),
        with(GOLDEN, "\n\n", "\n"),
        format!("{GOLDEN}\n"),
        format!("\n{GOLDEN}"),
        GOLDEN.replace('\n', "\r\n"),
    ] {
        assert_eq!(refusal(&other), KeyFileError::NotTheForm, "{other}");
    }
    // Such an apex can be that of another zone, so the file is kept.
    for apex in ["Example.org.", "example.org", "\\q"] {
        let read = read(&with(GOLDEN, "example.org.", apex));
        assert_eq!(KeyFileVerdict::of(&read), KeyFileVerdict::Keep, "{apex}");
        let error = read.unwrap_err();
        assert_eq!(error, KeyFileError::OtherApex);
        assert_eq!(
            error.to_string(),
            "the key file does not name the apex of this zone in its canonical form"
        );
    }
}

/// A changed octet is refused or gives another identity. Break: take the digest of a part.
#[test]
fn a_changed_octet_never_keeps_the_identity() {
    let whole = one().identity();
    let mut octets = GOLDEN.as_bytes().to_vec();
    for at in 0..octets.len() {
        octets[at] ^= 1;
        let id = KeyFileId::read_from(&mut &octets[..]).unwrap();
        assert_ne!(id, whole, "{at}");
        if let Ok(file) = KeyFile::read_from(&apex("example.org."), &mut &octets[..]) {
            assert_eq!(file.identity(), id, "{at}");
        }
        octets[at] ^= 1;
    }
}

/// The test takes the digest of the text itself. A tag with a zero before it, far into the file, is
/// another spelling. Break: take the digest of the first 1024 octets.
#[test]
fn the_identity_is_the_digest_of_the_whole_file() {
    let key = |name, state| stored(RSA, Csk, state, &rsa_key(name).pkcs8);
    let keys = vec![key("rsa-4096", Active), key("rsa-3072", Incoming)];
    let file = KeyFile::new(1, &apex("example.org."), RSA, KeyMode::Csk, keys).unwrap();
    let text = text(&file);
    assert!(text.len() > 5000, "{}", text.len());
    let expected = KeyFileId::from_octets(*blake3::hash(text.as_bytes()).as_bytes());
    assert_eq!(file.identity(), expected);
    assert_eq!(read(&text).unwrap().identity(), expected);
    assert_eq!(KeyFileId::read_from(&mut text.as_bytes()), Ok(expected));

    let at = text.rfind("tag = ").unwrap() + 6;
    let other = format!("{}0{}", &text[..at], &text[at..]);
    assert_eq!(refusal(&other), KeyFileError::NotTheForm);
    assert_ne!(KeyFileId::read_from(&mut other.as_bytes()), Ok(expected));
}

/// The name of a retired file needs the revision where the keys do not load. Break: read the keys.
#[test]
fn a_revision_needs_no_key() {
    let revision = |text: &str| KeyFile::revision_of(&apex("example.org."), &mut text.as_bytes());
    let expected = read(GOLDEN).unwrap().revision();
    let end = GOLDEN.find("algorithm").unwrap();
    for text in [
        GOLDEN,
        &GOLDEN[..end],
        &with(GOLDEN, "private = \"", "private = \"!"),
    ] {
        assert_eq!(revision(text), Ok(expected));
    }
    for (text, error) in [
        (
            with(GOLDEN, "example.org.", "example.com."),
            KeyFileError::OtherApex,
        ),
        (
            with(GOLDEN, "version = 1", "version = 2"),
            KeyFileError::Version,
        ),
        (GOLDEN[..end - 1].to_owned(), KeyFileError::NotTheForm),
        (
            with(GOLDEN, &format!("revision = {expected}"), "revision = 0"),
            KeyFileError::Set(KeySetError::Revision),
        ),
    ] {
        assert_eq!(revision(&text), Err(error), "{text}");
    }
}

/// No read comes after the line of the apex, so a reader that fails right after it gives the apex, and
/// one that fails right before the end of that line gives its fault. Break: read the whole file.
#[test]
fn an_apex_needs_no_read_after_its_line() {
    struct Fails<'a>(&'a [u8]);
    impl std::io::Read for Fails<'_> {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            self.0.read(into)
        }
    }
    let end = GOLDEN.find("algorithm").unwrap();
    let read = |end: usize| KeyFile::apex_of(&mut Fails(&GOLDEN.as_bytes()[..end]));
    assert_eq!(read(end), Ok(apex("example.org.")));
    let failed = KeyFileError::Unread(std::io::ErrorKind::TimedOut);
    assert_eq!(read(end - 1), Err(failed));
}

/// The apex comes from the head alone, in the one spelling that a file has, and so does its revision.
/// Breaks: read the keys. Take another spelling of the revision.
/// Take another spelling of the apex. Leave an escape in the name.
#[test]
fn an_apex_needs_no_zone_and_no_key() {
    let read = |text: &str| KeyFile::apex_of(&mut text.as_bytes());
    let end = GOLDEN.find("algorithm").unwrap();
    for text in [
        GOLDEN,
        &GOLDEN[..end],
        &with(GOLDEN, "private = \"", "private = \"!"),
    ] {
        assert_eq!(read(text), Ok(apex("example.org.")));
    }
    for name in [
        "*.example.org.",
        r#"a\.b\\c\"d.example."#,
        r"\000\255\032.example.",
        ".",
    ] {
        let name = apex(name);
        let key = stored(ED25519, Csk, Active, &ed25519(1));
        let file = KeyFile::new(1, &name, ED25519, KeyMode::Csk, vec![key]).unwrap();
        assert_eq!(read(&text(&file)), Ok(name));
    }
    let form = KeyFileError::NotTheForm;
    for (other, error) in [
        ("example.ORG.", form),
        ("example.org", form),
        (r"\\101xample.org.", form),
        ("exam..ple.", form),
        ("", form),
    ] {
        assert_eq!(
            read(&with(GOLDEN, "example.org.", other)),
            Err(error),
            "{other}"
        );
    }
    let revision = |text: &str| {
        let line = GOLDEN.lines().nth(1).unwrap();
        read(&with(GOLDEN, line, &format!("revision = {text}")))
    };
    for text in ["1", "9223372036854775807"] {
        assert_eq!(revision(text), Ok(apex("example.org.")), "{text}");
    }
    let range = KeyFileError::Set(KeySetError::Revision);
    for (text, error) in [
        ("+1", form),
        ("01", form),
        (" 1", form),
        ("0", range),
        ("9223372036854775808", range),
        ("99999999999999999999", form),
    ] {
        assert_eq!(revision(text), Err(error), "{text}");
    }
    let later = with(GOLDEN, "version = 1", "version = 2");
    assert_eq!(read(&later), Err(KeyFileError::Version));
    assert_eq!(read(&GOLDEN[..end - 1]), Err(form));
}

/// Break: the identity is the revision.
#[test]
fn two_files_with_one_revision_have_two_identities() {
    let file = |number| {
        let key = stored(ED25519, Csk, Active, &ed25519(number));
        KeyFile::new(7, &apex("example.org."), ED25519, KeyMode::Csk, vec![key]).unwrap()
    };
    assert_eq!(file(1).identity(), file(1).identity());
    assert_ne!(file(1).identity(), file(2).identity());
}

/// Break: `KeyFileId::read_from` calls the reader of the keys.
#[test]
fn an_identity_needs_no_key_that_loads() {
    let broken = with(GOLDEN, "\"MIGHAgEA", "\"MIGHAgEB");
    assert_eq!(refusal(&broken), KeyFileError::Key(KeyError::NotLoaded));
    for text in [GOLDEN, &broken, "", "no key file"] {
        assert_eq!(
            KeyFileId::read_from(&mut text.as_bytes()).unwrap(),
            KeyFileId::from_octets(*blake3::hash(text.as_bytes()).as_bytes())
        );
    }
}

/// The first line is read before the size is judged. Break: judge the size first, or the version
/// last.
#[test]
fn a_file_of_a_later_build_is_not_damaged() {
    let long = "x".repeat(KeyFile::MAX_OCTETS);
    for version in ["2", "10", "999999999"] {
        for text in [
            format!("version = {version}\n"),
            format!("version = {version}\nanother = \"form\"\n"),
            format!("version = {version}\n{long}"),
        ] {
            let read = read(&text);
            assert_eq!(KeyFileVerdict::of(&read), KeyFileVerdict::Keep, "{version}");
            assert_eq!(read.unwrap_err(), KeyFileError::Version);
        }
        let text = format!("version = {version}\n{long}");
        assert_eq!(
            KeyFileId::read_from(&mut text.as_bytes()),
            Err(KeyFileError::Version)
        );
    }
    for version in ["0", "01", "-1", "1.0", "\"2\"", "1000000000", ""] {
        let text = with(GOLDEN, "version = 1", &format!("version = {version}"));
        assert_eq!(refusal(&text), KeyFileError::NotTheForm, "{version}");
    }
    let large = format!("version = 1\n{long}");
    assert_eq!(refusal(&large), KeyFileError::TooLarge);
    assert_eq!(
        KeyFileId::read_from(&mut large.as_bytes()),
        Err(KeyFileError::TooLarge)
    );
    assert_eq!(refusal(&long), KeyFileError::NotTheForm);
}

/// A restore moves a damaged file aside and leaves each other one. Break: call a key that does not
/// load damaged.
#[test]
fn a_file_that_can_be_good_is_kept() {
    let of = |error| KeyFileVerdict::of(&Err(error));
    for error in [
        KeyFileError::Unread(std::io::ErrorKind::PermissionDenied),
        KeyFileError::Version,
        KeyFileError::OtherApex,
        KeyFileError::Key(KeyError::NotLoaded),
        KeyFileError::Key(KeyError::RsaTrial),
    ] {
        assert_eq!(of(error), KeyFileVerdict::Keep);
        assert!(!error.to_string().contains("damaged"), "{error}");
    }
    for error in [
        KeyFileError::TooLarge,
        KeyFileError::NotTheForm,
        KeyFileError::Set(KeySetError::Role),
        KeyFileError::Tag,
    ] {
        assert_eq!(of(error), KeyFileVerdict::Damaged);
    }
    assert_eq!(KeyFileVerdict::of(&read(GOLDEN)), KeyFileVerdict::Readable);
}

#[test]
fn a_file_that_is_not_read_gives_the_kind() {
    struct Fails;
    impl std::io::Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "sentinel",
            ))
        }
    }
    let expected = KeyFileError::Unread(std::io::ErrorKind::TimedOut);
    let refused = KeyFile::read_from(&apex("example.org."), &mut Fails).unwrap_err();
    assert_eq!(refused, expected);
    assert_eq!(KeyFileId::read_from(&mut Fails), Err(expected));
    assert_eq!(expected.to_string(), "the key file was not read: timed out");
}

/// A key of 4096 octets with attributes fits, and one of 4097 does not, though both have as much
/// base64. Break: no bound in the reader of the file.
#[test]
fn a_key_has_one_bound_in_the_file() {
    let entry = |octets| {
        let file = support::padded_ed25519(octets);
        let mut text = text(&ed25519_file(KeyMode::Csk, &[(Csk, Active)]).unwrap());
        let start = text.find("private = \"").unwrap() + 11;
        let end = text.len() - 2;
        text.replace_range(start..end, &support::to_base64(&file));
        text
    };
    assert!(read(&entry(4096)).is_ok());
    // Both have a text as long as that of 4096 octets.
    for large in [4097, 4098] {
        assert_eq!(refusal(&entry(large)), KeyFileError::NotTheForm);
    }
}

/// Each way to give a key away through a descriptor that this crate can see. Break: each condition
/// left out.
#[test]
fn a_file_is_written_only_to_a_new_file() {
    let refused = |file: &std::fs::File| {
        let error = one().write_to(file).unwrap_err();
        assert!(matches!(error, WriteError::NotANewFile), "{error:?}");
    };
    let named = tempfile::NamedTempFile::new().unwrap();
    let mode = |mode| {
        let permissions = std::fs::Permissions::from_mode(mode);
        named.as_file().set_permissions(permissions).unwrap();
    };
    for wrong in [0o644, 0o640, 0o700, 0o400, 0o4600] {
        mode(wrong);
        refused(named.as_file());
        assert_eq!(named.as_file().metadata().unwrap().len(), 0);
    }
    mode(0o600);

    // A file whose content was cut while its descriptor stays past the start.
    let mut file = named.as_file();
    file.write_all(b"xx").unwrap();
    named.as_file().set_len(0).unwrap();
    refused(file);

    let full = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(full.path(), b"x").unwrap();
    refused(full.as_file());

    let device = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    refused(&device);
}

/// Break: drop the error of the write.
#[test]
fn a_write_that_fails_is_an_error() {
    let named = tempfile::NamedTempFile::new().unwrap();
    let closed_to_writes = std::fs::File::open(named.path()).unwrap();
    let error = one().write_to(&closed_to_writes).unwrap_err();
    assert!(matches!(error, WriteError::Failed(_)), "{error:?}");
    assert_eq!(error.to_string(), "the key file was not written");
}

/// The whole text is compared, so nothing of a key can be in it. Break: a field that prints the
/// octets of `stored`.
#[test]
fn a_debug_shows_the_public_facts_alone() {
    let file = one();
    let key = "StoredKey { key: SigningKey { algorithm: EcdsaP256Sha256, role: Csk, \
               key_tag: 55648, .. }, state: Active, .. }";
    assert_eq!(format!("{:?}", file.keys()[0]), key);
    let identity = blake3::hash(GOLDEN.as_bytes()).to_hex();
    assert_eq!(
        format!("{file:?}"),
        format!(
            "KeyFile {{ revision: 7, apex: example.org., algorithm: EcdsaP256Sha256, mode: Csk, \
             identity: KeyFileId({identity}), keys: [{key}], .. }}"
        )
    );
    assert_eq!(file.identity().to_string(), identity.as_str());
}

/// A sentinel in the place of each value of the file. Break: an error that keeps the bad line.
#[test]
fn an_error_shows_nothing_of_the_file() {
    const SENTINEL: &str = "U2VudGluZWxTZWNyZXQ5";
    let lines: Vec<&str> = GOLDEN.lines().collect();
    let mut refused = 0;
    for at in 0..lines.len() {
        let line = lines[at];
        let (name, _) = line.split_once(" = ").unwrap_or((line, ""));
        for bad in [
            format!("{name} = {SENTINEL}"),
            format!("{name} = \"{SENTINEL}\""),
            SENTINEL.to_owned(),
        ] {
            let mut changed = lines.clone();
            changed[at] = &bad;
            let error = refusal(&(changed.join("\n") + "\n"));
            let shown = format!("{error} {error:?} {error:#?}").to_lowercase();
            for form in [
                SENTINEL.to_lowercase(),
                "sentinelsecret9".to_owned(),
                "53656e74696e656c".to_owned(),
                "83, 101, 110, 116".to_owned(),
            ] {
                assert!(!shown.contains(&form), "line {at}");
            }
            assert!(
                std::error::Error::source(&error)
                    .is_none_or(|of| !of.to_string().contains(SENTINEL))
            );
            refused += 1;
        }
    }
    assert_eq!(refused, lines.len() * 3);

    // Such a type holds no `String`, and no borrowed part of an input.
    fn owns_no_text<T: Copy + 'static>() {}
    owns_no_text::<KeyFileError>();
    owns_no_text::<KeySetError>();
    owns_no_text::<signer::ImportError>();
}
