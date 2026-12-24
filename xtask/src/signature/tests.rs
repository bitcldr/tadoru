//! Each run of these tests makes its own keys in memory. No private key stands in this file, and no
//! test writes one into a file.

use std::path::PathBuf;
use std::sync::LazyLock;

use ring::rand::SecureRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

use super::*;

/// A key pair of this run of the tests, both halves in hexadecimal.
struct TestKey {
    secret: String,
    public: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn made() -> TestKey {
    let mut seed = [0; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut seed)
        .expect("random bytes");
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed).expect("a key");
    TestKey {
        secret: hex(&seed),
        public: hex(pair.public_key().as_ref()),
    }
}

/// The key that the tests pin, and another key.
static PINNED: LazyLock<TestKey> = LazyLock::new(made);
static OTHER: LazyLock<TestKey> = LazyLock::new(made);

/// The public keys of RFC 8032 section 7.1, whose private halves the RFC prints: TEST 1, TEST 2,
/// TEST 3, TEST 1024 and TEST SHA(abc).
const RFC_PUBLIC: [&str; 5] = [
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
    "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
];

/// The signature of the empty message by TEST 1, and of `af82` by TEST 3.
const RFC_SIGNATURE_1: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
const RFC_SIGNATURE_3: &str = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
        .collect()
}

fn pem_of(label: &str, prefix: &[u8], key: &str) -> String {
    let mut der = prefix.to_vec();
    der.extend(bytes(key));
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

/// The DER of an Ed25519 private key (PKCS#8 version 1) before its seed of 32 bytes.
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// The private key of `secret` as `openssl genpkey -algorithm ed25519` writes it.
fn private_pem(secret: &str) -> String {
    pem_of("PRIVATE KEY", &PKCS8_PREFIX, secret)
}

/// The signature of `text` by `key`.
fn sign(key: &TestKey, text: &[u8]) -> [u8; SIGNATURE_LEN] {
    let pair = Ed25519KeyPair::from_seed_unchecked(&bytes(&key.secret)).expect("a key");
    pair.sign(text).as_ref().try_into().expect("64 bytes")
}

/// The public key of `public` as `openssl pkey -pubout` writes it.
fn public_pem(public: &str) -> String {
    pem_of("PUBLIC KEY", &SPKI_PREFIX, public)
}

fn public(public: &str) -> PublicKey {
    PublicKey::from_pem(&public_pem(public)).expect("a test key")
}

/// The check takes the signatures that the RFC prints.
#[test]
fn the_check_takes_the_signatures_of_rfc_8032() {
    for (key, message, signature) in [
        (RFC_PUBLIC[0], "", RFC_SIGNATURE_1),
        (RFC_PUBLIC[2], "af82", RFC_SIGNATURE_3),
    ] {
        assert!(check(&public(key), &bytes(message), &bytes(signature)).is_ok());
        assert!(check(&public(key), b"other", &bytes(signature)).is_err());
    }
}

/// The signature covers the bytes of the file, and nothing else: one byte more, one byte less, a
/// changed byte, or the digest of the file in place of the file, each fails.
#[test]
fn a_signature_checks_over_the_file_alone() {
    let text = b"aaaa  tadoru-0.2.0-linux-amd64.tar.gz\n".to_vec();
    let signature = sign(&PINNED, &text);
    let pinned = public(&PINNED.public);
    assert!(check(&pinned, &text, &signature).is_ok());
    let mut longer = text.clone();
    longer.push(b'\n');
    let shorter = text[..text.len() - 1].to_vec();
    let mut changed = text.clone();
    changed[0] = b'b';
    let digest = Sha256::digest(&text).to_vec();
    for other in [longer, shorter, changed, digest] {
        assert!(
            matches!(
                check(&pinned, &other, &signature),
                Err(Error::SignatureBad { .. })
            ),
            "{other:?}"
        );
    }
    // Another key does not pass it either.
    assert!(check(&public(&OTHER.public), &text, &signature).is_err());
}

/// The command of the job `sign`, read out of `release.yml` and run in bash with a test key, makes a
/// signature that the helper takes, and the openssl of the install script takes it too. CI has
/// `openssl`. A host other than Linux whose `openssl` lacks `-rawin` skips and says so.
#[test]
fn the_command_of_the_release_makes_a_signature_that_the_helper_takes() {
    let help = std::process::Command::new("openssl")
        .args(["pkeyutl", "-help"])
        .output()
        .map(|help| [help.stdout, help.stderr].concat())
        .unwrap_or_default();
    if !cfg!(target_os = "linux") && !String::from_utf8_lossy(&help).contains("-rawin") {
        eprintln!("skipped: this host has no openssl with -rawin");
        return;
    }
    let workflow = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/release.yml");
    let workflow = std::fs::read_to_string(workflow).expect("release.yml");
    let commands: Vec<&str> = workflow
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("openssl pkeyutl -sign "))
        .collect();
    let [command] = commands[..] else {
        panic!("release.yml signs in another way: {commands:?}");
    };
    let dir = tempfile::tempdir().expect("dir");
    let list = b"cccc  SHA256SUMS of a test\n";
    std::fs::write(dir.path().join(SUMS), list).expect("a list");
    let run = |program: &str, args: &[&str], key: &str| {
        std::process::Command::new(program)
            .args(args)
            .env("KEY", key)
            .current_dir(dir.path())
            .output()
            .expect("the program starts")
    };
    // A secret pasted into a form of the browser can have CRLF, or no newline at its end.
    let pem = private_pem(&PINNED.secret);
    for key in [
        pem.clone(),
        pem.replace('\n', "\r\n"),
        pem.trim_end().to_owned(),
    ] {
        let _ = std::fs::remove_file(dir.path().join(SIGNATURE));
        let done = run("bash", &["-euo", "pipefail", "-c", command], &key);
        assert!(done.status.success(), "{done:?}");
        let made = std::fs::read(dir.path().join(SIGNATURE)).expect("a signature");
        assert_eq!(made, sign(&PINNED, list), "Ed25519 gives one signature");
        assert!(check(&public(&PINNED.public), list, &made).is_ok());
    }
    std::fs::write(dir.path().join("public.pem"), public_pem(&PINNED.public)).expect("a key");
    let verify =
        "pkeyutl -verify -pubin -inkey public.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig";
    let checked = run("openssl", &verify.split(' ').collect::<Vec<_>>(), "");
    assert!(checked.status.success(), "{checked:?}");
    // The fingerprint is the one of `openssl pkey -outform DER | sha256sum`.
    let der = "pkey -pubin -in public.pem -outform DER";
    let der = run("openssl", &der.split(' ').collect::<Vec<_>>(), "");
    assert!(der.status.success(), "{der:?}");
    assert_eq!(
        format!("{:x}", Sha256::digest(&der.stdout)),
        public(&PINNED.public).fingerprint()
    );
}

/// The two keys that the maintainer gave, by the fingerprints that the maintainer read from them. The
/// helper carries the first one, and the page on installing names both.
#[test]
fn the_release_keys_are_the_ones_of_the_maintainer() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let read = |name: &str| std::fs::read_to_string(root.join(name)).expect("a file");
    let manual = read("manual/server/install.md");
    let release = read("packaging/release-key.pem");
    assert_eq!(release, RELEASE_KEY);
    for (text, fingerprint) in [
        (
            release,
            "52687b4c10fc901deaef08ef8469263a1fbc0442dafcc3de48e882b7c1e432f4",
        ),
        (
            read("packaging/release-key-standby.pem"),
            "bba77693e420b8d5ef8ebd5cee2039c6f4c9dc835819e848cc0317c1a14408e7",
        ),
    ] {
        let key = PublicKey::from_pem(&text).expect("a public key");
        assert_eq!(key.fingerprint(), fingerprint);
        assert!(
            manual.contains(fingerprint),
            "the manual lacks {fingerprint}"
        );
    }
    assert!(check_key().is_ok_and(|found| found.starts_with("52687b4c")));
}

/// The forms that a public key and a signature may not take, each refused.
#[test]
fn a_malformed_key_or_signature_is_refused() {
    let good = public_pem(&PINNED.public);
    for text in [
        good.clone(),
        good.replace('\n', "\r\n"),
        good.trim_end().to_owned(),
    ] {
        assert!(PublicKey::from_pem(&text).is_ok(), "{text:?}");
    }
    let body = good.lines().nth(1).expect("the body").to_owned();
    let mut ed448 = SPKI_PREFIX;
    ed448[8] = 0x71;
    for (case, text) in [
        ("a private key", private_pem(&PINNED.secret)),
        ("Ed448", pem_of("PUBLIC KEY", &ed448, &PINNED.public)),
        (
            "a short key",
            pem_of("PUBLIC KEY", &SPKI_PREFIX, &PINNED.public[..62]),
        ),
        (
            "two lines of base64",
            good.replace(&body, &format!("{}\n{}", &body[..32], &body[32..])),
        ),
        ("no base64", good.replace(&body, "not base64 !")),
        ("empty", String::new()),
        ("a blank line after the footer", format!("{good}\n")),
    ] {
        assert!(PublicKey::from_pem(&text).is_err(), "{case}");
    }
    let signature = sign(&PINNED, b"x");
    for len in [0, 63, 65] {
        let mut other = signature.to_vec();
        other.resize(len, 0);
        assert!(
            check(&public(&PINNED.public), b"x", &other).is_err(),
            "{len}"
        );
    }
}

/// A private copy of a payload with `list` as its `SHA256SUMS`, the SHA-256 of that list, and the
/// path for the file of its signature, which is outside the copy.
fn copy_with(list: &[u8]) -> (tempfile::TempDir, PathBuf, String, PathBuf) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let copy = dir.path().join("copy");
    std::fs::create_dir(&copy).expect("a copy");
    std::fs::write(copy.join(SUMS), list).expect("a list");
    let sums = format!("{:x}", Sha256::digest(list));
    let signature = dir.path().join("downloaded");
    (dir, copy, sums, signature)
}

/// The release of a payload before its signature: the list alone.
fn unsigned() -> Expected {
    let digest = |fill: &str| Digest256::try_from(format!("sha256:{}", fill.repeat(64)));
    let list = ExpectedAsset {
        name: SUMS.to_owned(),
        digest: digest("a").expect("a digest"),
    };
    Expected::new(vec![list], digest("e").expect("a digest")).expect("a release")
}

/// The publish stages take the signature as the last asset, by the digest of its bytes, and the copy
/// that they upload from holds the same bytes.
#[test]
fn a_signature_of_the_release_key_becomes_an_asset() {
    let list = b"aaaa  tadoru-install.sh\n";
    let (_dir, copy, sums, file) = copy_with(list);
    let signature = sign(&PINNED, list);
    std::fs::write(&file, signature).expect("a signature");
    let release = add_signature(&public_pem(&PINNED.public), unsigned(), &file, &copy, &sums)
        .expect("a signed release");
    let [list, asset] = release.assets() else {
        panic!("the release has other assets: {release:?}");
    };
    assert_eq!(list.name, SUMS);
    assert_eq!(asset.name, "SHA256SUMS.sig");
    let digest = format!("sha256:{:x}", Sha256::digest(signature));
    assert_eq!(asset.digest, Digest256::try_from(digest).expect("a digest"));
    let copied = std::fs::read(copy.join("SHA256SUMS.sig")).expect("the copy");
    assert_eq!(copied, signature);
}

/// No other file passes, and a refusal adds nothing to the copy: a signature by another key, of
/// another list or cut short, no file, a link, a list that is not the one of the build job, a file
/// that is there already, and a helper that carries no release key.
#[test]
fn no_other_signature_becomes_an_asset() {
    type Change = fn(&Path, &Path);
    let list = b"aaaa  tadoru-install.sh\n";
    let good: Change = |file, _| {
        let signature = sign(&PINNED, b"aaaa  tadoru-install.sh\n");
        std::fs::write(file, signature).expect("a signature");
    };
    let pinned = public_pem(&PINNED.public);
    let cases: [(&str, &str, Option<&str>, Change, &str); 9] = [
        (
            "another key",
            &pinned,
            None,
            |file, _| {
                let signature = sign(&OTHER, b"aaaa  tadoru-install.sh\n");
                std::fs::write(file, signature).expect("a signature");
            },
            "is not a signature of SHA256SUMS",
        ),
        (
            "another list",
            &pinned,
            None,
            |file, _| {
                let signature = sign(&PINNED, b"bbbb  tadoru-install.sh\n");
                std::fs::write(file, signature).expect("a signature");
            },
            "is not a signature of SHA256SUMS",
        ),
        (
            "a short one",
            &pinned,
            None,
            |file, _| {
                let signature = sign(&PINNED, b"aaaa  tadoru-install.sh\n");
                std::fs::write(file, &signature[..63]).expect("a signature");
            },
            "is not a signature of SHA256SUMS",
        ),
        (
            "a long one",
            &pinned,
            None,
            |file, _| {
                let mut long = sign(&PINNED, b"aaaa  tadoru-install.sh\n").to_vec();
                long.push(0);
                std::fs::write(file, long).expect("a signature");
            },
            "not a regular file of at most 64 bytes",
        ),
        ("no file", &pinned, None, |_, _| {}, "cannot read "),
        (
            "a link",
            &pinned,
            None,
            |file, copy| {
                let target = copy.with_file_name("target");
                let signature = sign(&PINNED, b"aaaa  tadoru-install.sh\n");
                std::fs::write(&target, signature).expect("a signature");
                std::os::unix::fs::symlink(target, file).expect("a link");
            },
            "cannot read ",
        ),
        (
            "another build",
            &pinned,
            Some("0"),
            good,
            "the build job gave 0",
        ),
        (
            "no release key",
            "",
            None,
            good,
            "packaging/release-key.pem must hold",
        ),
        (
            "a public key of another form",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
            None,
            good,
            "is not an Ed25519 public key",
        ),
    ];
    for (name, pinned, sums, change, why) in cases {
        let (_dir, copy, real, file) = copy_with(list);
        change(&file, &copy);
        let found = add_signature(pinned, unsigned(), &file, &copy, sums.unwrap_or(&real));
        let text = found.err().map(|error| error.to_string());
        assert!(
            text.as_ref().is_some_and(|text| text.contains(why)),
            "{name}: {text:?}"
        );
        assert!(
            !copy.join(SIGNATURE).exists(),
            "{name}: the copy has a signature"
        );
    }
    // A payload that brings a file of this name keeps it, and the run stops.
    let (_dir, copy, sums, file) = copy_with(list);
    good(&file, &copy);
    std::fs::write(copy.join(SIGNATURE), b"other").expect("a file");
    assert!(add_signature(&pinned, unsigned(), &file, &copy, &sums).is_err());
    let kept = std::fs::read(copy.join(SIGNATURE)).expect("the file");
    assert_eq!(kept, b"other");
}

/// `check-key` refuses a helper that carries no release key, and names the file.
#[test]
fn the_placeholder_is_no_release_key() {
    let refused = pinned_key("").expect_err("a refusal").to_string();
    assert!(
        refused.contains("packaging/release-key.pem must hold"),
        "{refused}"
    );
}
