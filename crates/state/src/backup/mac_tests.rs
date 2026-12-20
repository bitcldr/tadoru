//! The MAC over the manifest of an archive with a passphrase, its keys, and the policy for an
//! archive without one.

use super::mac::{ARGON2_RUNS, Cost, Sealing, WRITE_COST, split};
use super::tests::{PASSPHRASE, a_server};
use super::*;

/// A cost that a test can run many times: the reader takes it from the archive.
const CHEAP: Cost = Cost {
    memory_kib: 64,
    passes: 1,
    lanes: 1,
};

/// The archive that `tadoru backup` wrote at b924d293d, before the MAC: alice as a viewer, a sealed
/// accounts file, and the passphrase below. Made once by the binary of that commit, and never
/// written again.
const FIXTURE: &str = "tests/fixtures/archive-b924d293d.tar.gz";
const FIXTURE_PASSPHRASE: &str = "the passphrase of the archive of b924d293d";

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE)
}

fn runs() -> u32 {
    ARGON2_RUNS.with(std::cell::Cell::get)
}

fn passphrase() -> tadoru_core::Secret {
    tadoru_core::Secret::new(PASSPHRASE)
}

/// Each entry of an archive, in its order: the name, the type and the bytes.
fn entries_of(archive: &Path) -> Vec<(String, tar::EntryType, Vec<u8>)> {
    let file = std::fs::File::open(archive).unwrap();
    let mut reading = tar::Archive::new(flate2::read::GzDecoder::new(file));
    let mut found = Vec::new();
    for entry in reading.entries().unwrap() {
        let mut entry = entry.unwrap();
        let name = entry.path().unwrap().display().to_string();
        let kind = entry.header().entry_type();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).unwrap();
        found.push((name, kind, bytes));
    }
    found
}

/// The decompressed tar of `entries`, each a plain file.
fn tar_of(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut writing = tar::Builder::new(Vec::new());
    for (name, bytes) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        writing.append_data(&mut header, name, &bytes[..]).unwrap();
    }
    writing.into_inner().unwrap()
}

/// An archive at `to` of `entries`, each a plain file, compressed.
fn packed(to: &Path, entries: &[(String, Vec<u8>)]) {
    let mut gzip = flate2::write::GzEncoder::new(
        std::fs::File::create(to).unwrap(),
        flate2::Compression::default(),
    );
    std::io::Write::write_all(&mut gzip, &tar_of(entries)).unwrap();
    gzip.finish().unwrap();
}

/// The plain entries of `archive`, with the manifest, the MAC and each file as `change` leaves
/// them, in their order. `change` sees the name and the bytes, and drops an entry with `None`.
fn changed(archive: &Path, to: &Path, mut change: impl FnMut(&str, Vec<u8>) -> Option<Vec<u8>>) {
    let entries: Vec<(String, Vec<u8>)> = entries_of(archive)
        .into_iter()
        .filter_map(|(name, _, bytes)| change(&name, bytes).map(|bytes| (name, bytes)))
        .collect();
    packed(to, &entries);
}

/// The text of a manifest, written as a backup writes it.
fn text_of(manifest: &Manifest) -> Vec<u8> {
    serde_json::to_vec_pretty(manifest).unwrap()
}

fn refusal(result: Result<Staged, StoreError>) -> String {
    result.expect_err("refused").to_string()
}

const MAC_REFUSAL: &str = "the passphrase is wrong, or the archive changed after it was written";
const NO_MAC_REFUSAL: &str = "this archive carries no MAC";

/// An archive of [`a_server`], written at `cost`.
fn written_at(cost: Cost) -> (tempfile::TempDir, What, PathBuf, Backed) {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    WRITE_COST.with(|set| set.set(Some(cost)));
    let backed = write(&what, &archive).unwrap();
    WRITE_COST.with(|set| set.set(None));
    (dir, what, archive, backed)
}

/// A backup with a passphrase records the settings that it ran, and the MAC is the second entry,
/// 64 lowercase hexadecimal digits that the keys of those settings make over the bytes of the
/// first. Break: write `Cost::BEFORE_KEYS`, or leave the MAC out.
#[test]
fn the_settings_and_the_mac_are_written() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let encryption = backed.manifest.encryption.as_ref().unwrap();
    let keys = encryption.keys.as_ref().unwrap();
    assert_eq!(
        (keys.kdf.as_str(), keys.memory_kib, keys.passes, keys.lanes),
        ("argon2id", 65_536, 3, 1)
    );
    assert_eq!(
        (keys.split.as_str(), keys.mac.as_str()),
        ("hkdf-sha256", "hmac-sha256")
    );
    let entries = entries_of(&archive);
    assert_eq!(entries[0].0, MANIFEST);
    assert_eq!(entries[1].0, MANIFEST_MAC);
    assert!(entries[0].1.is_file() && entries[1].1.is_file());
    let mac = &entries[1].2;
    assert_eq!(mac.len(), 64);
    assert!(
        mac.iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    let sealing = Sealing::of(&passphrase(), encryption, keys).unwrap();
    assert_eq!(sealing.sign(&entries[0].2).unwrap().as_bytes(), &mac[..]);
    // The secret opens with the first key of the split, and not with the output of Argon2id.
    let made = Cost::ARCHIVE.run(&passphrase(), &encryption.salt).unwrap();
    let sealed = &entries
        .iter()
        .find(|(name, _, _)| name == "state/secrets/dnssec/key")
        .unwrap()
        .2;
    let copy = dir.path().join("sealed");
    for (key, opens) in [(split(&made).unwrap().0, true), (made, false)] {
        std::fs::write(&copy, sealed).unwrap();
        let opened = open_sealed(&copy, &key, Path::new("secrets/dnssec/key"));
        assert_eq!(opened.is_ok(), opens);
    }
    let staged = stage(&archive, "0.1.0", Some(&passphrase())).unwrap();
    assert_eq!(staged.checked, Checked::Mac);
}

/// A restore takes the settings of the archive, not its own: an archive written at another cost
/// stages, and its keys open its secrets. Break: derive at `Cost::ARCHIVE` in the reader.
#[test]
fn a_restore_takes_the_settings_that_the_archive_records() {
    for cost in [
        CHEAP,
        Cost {
            memory_kib: 1024,
            passes: 2,
            lanes: 1,
        },
    ] {
        let (_dir, _what, archive, backed) = written_at(cost);
        let keys = backed.manifest.encryption.unwrap().keys.unwrap();
        assert_eq!(
            (keys.memory_kib, keys.passes),
            (cost.memory_kib, cost.passes)
        );
        let staged = stage(&archive, "0.1.0", Some(&passphrase())).unwrap();
        assert_eq!(staged.checked, Checked::Mac);
        assert!(staged.sealed.is_empty());
    }
}

/// With the right passphrase, a restore refuses an archive in which a plain file and its blake3
/// changed, and one in which a sealed file and its blake3 changed, with the refusal of the MAC.
/// Break: skip the check of the MAC.
#[test]
fn a_changed_file_and_its_checksum_are_refused() {
    let (dir, _what, archive, backed) = written_at(CHEAP);
    for (path, bytes) in [
        (
            "generations/1/server.toml",
            b"forwarders = [\"192.0.2.1\"]\n".to_vec(),
        ),
        ("secrets/dnssec/key", vec![7u8; 64]),
    ] {
        let mut manifest = backed.manifest.clone();
        let entry = manifest
            .entries
            .iter_mut()
            .find(|entry| entry.path == Path::new(path))
            .unwrap();
        entry.bytes = bytes.len() as u64;
        entry.blake3 = blake3::hash(&bytes).to_hex().to_string();
        let crafted = dir.path().join("crafted.tar.gz");
        let inside = format!("state/{path}");
        changed(&archive, &crafted, |name, old| match name {
            MANIFEST => Some(text_of(&manifest)),
            _ if name == inside => Some(bytes.clone()),
            _ => Some(old),
        });
        let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
        assert!(error.contains(MAC_REFUSAL), "{path}: {error}");
        // The same archive with the MAC that the passphrase makes stages: what refused it was the
        // MAC alone.
        let resigned = dir.path().join("resigned.tar.gz");
        let mut writing = tar::Builder::new(Vec::new());
        for (name, _, bytes) in entries_of(&crafted) {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_cksum();
            match name.as_str() {
                MANIFEST_MAC => super::tests::signed(&mut writing, &manifest, &text_of(&manifest)),
                _ => writing.append_data(&mut header, &name, &bytes[..]).unwrap(),
            }
        }
        let mut gzip = flate2::write::GzEncoder::new(
            std::fs::File::create(&resigned).unwrap(),
            flate2::Compression::default(),
        );
        std::io::Write::write_all(&mut gzip, &writing.into_inner().unwrap()).unwrap();
        gzip.finish().unwrap();
        let staged = stage(&resigned, "0.1.0", Some(&passphrase()));
        match path {
            // A sealed file of the attacker's does not open with the key of the archive.
            "secrets/dnssec/key" => assert!(refusal(staged).contains("does not open")),
            _ => assert_eq!(staged.unwrap().checked, Checked::Mac),
        }
    }
}

/// The MAC is checked before any entry past the head is read: an archive that is the head alone
/// passes the MAC and then misses its files; with the wrong passphrase, or a changed manifest, it
/// is refused by the MAC. A wrong passphrase on a changed archive gets the same refusal. Break:
/// check the MAC after the unpack, and the head alone is refused for its missing files first.
#[test]
fn the_mac_comes_before_any_entry() {
    let (dir, _what, archive, backed) = written_at(CHEAP);
    let head = dir.path().join("head.tar.gz");
    changed(&archive, &head, |name, bytes| {
        [MANIFEST, MANIFEST_MAC].contains(&name).then_some(bytes)
    });
    let error = refusal(stage(&head, "0.1.0", Some(&passphrase())));
    assert!(
        error.contains("is in the manifest and not in the archive"),
        "{error}"
    );

    let wrong = tadoru_core::Secret::new("not the passphrase");
    let error = refusal(stage(&head, "0.1.0", Some(&wrong)));
    assert!(error.contains(MAC_REFUSAL), "{error}");

    let mut manifest = backed.manifest.clone();
    manifest.revision = Revision::new(manifest.revision.value() + 1);
    let changed_head = dir.path().join("changed.tar.gz");
    changed(&head, &changed_head, |name, bytes| match name {
        MANIFEST => Some(text_of(&manifest)),
        _ => Some(bytes),
    });
    for passphrase in [passphrase(), wrong] {
        let error = refusal(stage(&changed_head, "0.1.0", Some(&passphrase)));
        assert!(error.contains(MAC_REFUSAL), "{error}");
    }
    // The whole archive with the wrong passphrase, as an operator meets it.
    let error = refusal(stage(
        &archive,
        "0.1.0",
        Some(&tadoru_core::Secret::new("typo")),
    ));
    assert!(error.contains(MAC_REFUSAL), "{error}");
}

/// Every byte of the manifest and of the MAC is covered: a change of any one is refused by the
/// check. Break: compare a prefix of the MAC, or sign a part of the manifest.
#[test]
fn every_byte_of_the_manifest_and_of_the_mac_is_covered() {
    let (_dir, _what, archive, backed) = written_at(CHEAP);
    let encryption = backed.manifest.encryption.as_ref().unwrap();
    let sealing =
        Sealing::of(&passphrase(), encryption, encryption.keys.as_ref().unwrap()).unwrap();
    let head = Head::read(flate2::read::GzDecoder::new(
        std::fs::File::open(&archive).unwrap(),
    ))
    .unwrap();
    let mac = head.mac.unwrap();
    sealing.verify(&head.text, &mac).unwrap();
    for at in 0..head.text.len() {
        let mut text = head.text.clone();
        text[at] ^= 0x01;
        assert!(
            sealing.verify(&text, &mac).is_err(),
            "byte {at} of the manifest"
        );
    }
    for at in 0..mac.len() {
        let mut flipped = mac;
        flipped[at] ^= 0x80;
        assert!(
            sealing.verify(&head.text, &flipped).is_err(),
            "byte {at} of the MAC"
        );
    }
    let mut longer = head.text.clone();
    longer.push(b'\n');
    assert!(sealing.verify(&longer, &mac).is_err());
}

/// The MAC entry is 64 lowercase hexadecimal digits, a plain file, right after the manifest, and
/// a manifest with keys has one. A manifest is the first entry, as a plain file. Break: take the
/// MAC wherever it stands, or read it in either case.
#[test]
fn the_head_of_an_archive_has_one_shape() {
    let (dir, _what, archive, _backed) = written_at(CHEAP);
    let entries: Vec<(String, Vec<u8>)> = entries_of(&archive)
        .into_iter()
        .map(|(name, _, bytes)| (name, bytes))
        .collect();
    let mac = entries[1].1.clone();
    let mut wrong_digit = mac.clone();
    wrong_digit[0] = if wrong_digit[0] == b'0' { b'1' } else { b'0' };
    let upper = mac.to_ascii_uppercase();
    for (case, bytes, words) in [
        ("a digit", wrong_digit, MAC_REFUSAL),
        (
            "short",
            mac[..63].to_vec(),
            "is not 64 lowercase hexadecimal digits",
        ),
        (
            "long",
            [&mac[..], b"0"].concat(),
            "is not 64 lowercase hexadecimal digits",
        ),
        (
            "with a newline",
            [&mac[..], b"\n"].concat(),
            "is not 64 lowercase hexadecimal digits",
        ),
        (
            "upper case",
            upper,
            "is not 64 lowercase hexadecimal digits",
        ),
        (
            "not hex",
            vec![b'g'; 64],
            "is not 64 lowercase hexadecimal digits",
        ),
    ] {
        let mut crafted_entries = entries.clone();
        crafted_entries[1].1 = bytes;
        let crafted = dir.path().join("crafted.tar.gz");
        packed(&crafted, &crafted_entries);
        let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
        assert!(error.contains(words), "{case}: {error}");
    }
    let missing = "its manifest names keys and no manifest.mac follows it";
    let crafted = dir.path().join("crafted.tar.gz");
    // No MAC, and the MAC as the third entry.
    let mut without: Vec<_> = entries.clone();
    let moved = without.remove(1);
    packed(&crafted, &without);
    assert!(refusal(stage(&crafted, "0.1.0", Some(&passphrase()))).contains(missing));
    without.insert(2, moved.clone());
    packed(&crafted, &without);
    assert!(refusal(stage(&crafted, "0.1.0", Some(&passphrase()))).contains(missing));
    // Without a passphrase too: the shape is not a matter of the key.
    assert!(refusal(stage(&crafted, "0.1.0", None)).contains(missing));
    // Something before the manifest.
    let mut prepended = entries.clone();
    prepended.insert(0, (String::from("payload"), vec![0u8; 4096]));
    packed(&crafted, &prepended);
    assert!(
        refusal(stage(&crafted, "0.1.0", None)).contains("its first entry is not manifest.json")
    );
}

/// The head is read within [`HEAD_LIMIT`] bytes of the decompressed stream, whatever its headers
/// say: a GNU long name of 9 MiB before the manifest, a PAX header of 9 MiB before it, and one
/// between the manifest and its MAC, each refused with no read past the limit. Break:
/// read the head with no bound.
#[test]
fn the_head_is_read_within_its_limit() {
    struct Counted<'a> {
        bytes: &'a [u8],
        read: u64,
    }
    impl Read for Counted<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let read = self.bytes.read(buffer)?;
            self.read += read as u64;
            Ok(read)
        }
    }
    let large = 9 * 1024 * 1024;
    let long_name = [vec![b'a'; large], vec![0]].concat();
    let record = format!("{} comment={}\n", large + 20, "x".repeat(large));
    let manifest = Manifest {
        version: String::from("0.1.0"),
        revision: Revision::new(1),
        created: UnixSeconds::new(0),
        encryption: None,
        entries: Vec::new(),
        telemetry_copied_at: None,
        node: None,
    };
    let manifest = raw_entry(MANIFEST, tar::EntryType::Regular, &text_of(&manifest));
    let mac = raw_entry(MANIFEST_MAC, tar::EntryType::Regular, &[b'0'; 64]);
    let pax = raw_entry("pax", tar::EntryType::XHeader, record.as_bytes());
    let end = vec![0u8; 1024];
    let cases = [
        (
            "a long name before the manifest",
            [
                raw_entry("././@LongLink", tar::EntryType::GNULongName, &long_name),
                manifest.clone(),
                end.clone(),
            ]
            .concat(),
        ),
        (
            "a PAX header before the manifest",
            [pax.clone(), manifest.clone(), end.clone()].concat(),
        ),
        (
            "a PAX header before the MAC",
            [manifest, pax, mac, end].concat(),
        ),
    ];
    for (case, bytes) in cases {
        let mut counted = Counted {
            bytes: &bytes,
            read: 0,
        };
        assert!(Head::read(&mut counted).is_err(), "{case}");
        assert!(
            counted.read <= HEAD_LIMIT,
            "{case}: {} bytes read",
            counted.read
        );
    }
}

/// One entry of a `tar` stream as its bytes: a GNU header of `kind` for `name`, and `data` padded
/// to its blocks.
fn raw_entry(name: &str, kind: tar::EntryType, data: &[u8]) -> Vec<u8> {
    let mut header = tar::Header::new_gnu();
    header.set_path(name).unwrap();
    header.set_entry_type(kind);
    header.set_size(data.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    let mut bytes = header.as_bytes().to_vec();
    bytes.extend_from_slice(data);
    bytes.resize(bytes.len().div_ceil(512) * 512, 0);
    bytes
}

/// Settings that this build does not take are refused before any run of Argon2id, and so are a
/// cipher and a salt that no backup writes. Each value would be cheap to run, so a break that
/// drops the bounds counts a run rather than allocating much. Break: drop a bound.
#[test]
fn a_refused_setting_runs_no_argon2() {
    let (dir, _what, archive, backed) = written_at(CHEAP);
    let crafted = dir.path().join("crafted.tar.gz");
    type Change = fn(&mut Encryption);
    let cases: [(Change, &str); 12] = [
        (
            |e| e.keys.as_mut().unwrap().memory_kib = 65_537,
            "memory_kib 65537",
        ),
        (|e| e.keys.as_mut().unwrap().memory_kib = 7, "memory_kib 7"),
        (|e| e.keys.as_mut().unwrap().passes = 0, "passes 0"),
        (|e| e.keys.as_mut().unwrap().passes = 4, "passes 4"),
        (|e| e.keys.as_mut().unwrap().lanes = 0, "lanes 0"),
        (|e| e.keys.as_mut().unwrap().lanes = 2, "lanes 2"),
        (
            |e| e.keys.as_mut().unwrap().kdf = String::from("argon2i"),
            "argon2i",
        ),
        (
            |e| e.keys.as_mut().unwrap().split = String::from("hkdf-sha512"),
            "hkdf-sha512",
        ),
        (
            |e| e.keys.as_mut().unwrap().mac = String::from("hmac-sha1"),
            "hmac-sha1",
        ),
        (|e| e.cipher = String::from("aes-256-gcm"), "aes-256-gcm"),
        (|e| e.salt = String::from("abcd"), "salt"),
        (|e| e.salt = "a".repeat(129), "salt"),
    ];
    for (change, words) in cases {
        let mut manifest = backed.manifest.clone();
        change(manifest.encryption.as_mut().unwrap());
        changed(&archive, &crafted, |name, bytes| match name {
            MANIFEST => Some(text_of(&manifest)),
            _ => Some(bytes),
        });
        let before = runs();
        let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
        assert_eq!(runs(), before, "{words}: Argon2id ran");
        assert!(error.contains(words), "{words}: {error}");
    }
    // The control: the same rewrite with no change runs Argon2id once and stages.
    changed(&archive, &crafted, |_, bytes| Some(bytes));
    let before = runs();
    stage(&crafted, "0.1.0", Some(&passphrase())).unwrap();
    assert_eq!(runs(), before + 1);
}

/// One run of Argon2id per backup and one per restore, with three sealed files. Break: derive per
/// sealed file, as before.
#[test]
fn a_backup_and_a_restore_run_argon2_once() {
    let (dir, what) = a_server();
    std::fs::write(what.state_root.join("secrets/dnssec/other"), "another key").unwrap();
    crate::state_file::testing::command_store(&what.state_root).unwrap();
    let archive = dir.path().join("backup.tar.gz");
    WRITE_COST.with(|set| set.set(Some(CHEAP)));
    let before = runs();
    let backed = write(&what, &archive).unwrap();
    WRITE_COST.with(|set| set.set(None));
    assert_eq!(runs(), before + 1);
    assert_eq!(
        backed
            .manifest
            .entries
            .iter()
            .filter(|entry| entry.encrypted)
            .count(),
        3
    );
    let before = runs();
    stage(&archive, "0.1.0", Some(&passphrase())).unwrap();
    assert_eq!(runs(), before + 1);
}

/// A passphrase with nothing to seal still makes the keys and the MAC, and a restore checks it:
/// no secret file and no state file, so no copy of the accounts. Break: make the keys only where
/// something is sealed.
#[test]
fn a_passphrase_with_nothing_to_seal_still_signs() {
    let (dir, what) = a_server();
    std::fs::remove_dir_all(what.state_root.join("secrets")).unwrap();
    std::fs::remove_file(what.state_root.join(crate::state_file::STATE_FILE)).unwrap();
    let archive = dir.path().join("backup.tar.gz");
    WRITE_COST.with(|set| set.set(Some(CHEAP)));
    let backed = write(&what, &archive).unwrap();
    WRITE_COST.with(|set| set.set(None));
    assert!(backed.manifest.entries.iter().all(|entry| !entry.encrypted));
    assert!(backed.manifest.encryption.unwrap().keys.is_some());
    assert_eq!(entries_of(&archive)[1].0, MANIFEST_MAC);
    let staged = stage(&archive, "0.1.0", Some(&passphrase())).unwrap();
    assert_eq!(staged.checked, Checked::Mac);
}

/// Without a passphrase, a restore of an archive with a MAC stages what is plain, leaves the
/// secrets sealed, and says that nothing checked it. Break: report `Mac`.
#[test]
fn without_a_passphrase_nothing_is_checked() {
    let (_dir, _what, archive, _backed) = written_at(CHEAP);
    let staged = stage(&archive, "0.1.0", None).unwrap();
    assert_eq!(staged.checked, Checked::NoPassphrase);
    assert_eq!(
        staged.sealed,
        [accounts_entry(), PathBuf::from("secrets/dnssec/key")]
    );
}

/// The archive that b924d293d wrote: refused with a passphrase by default for its MAC, and with
/// `WithoutMac::Accept`, after one run at the frozen settings, and with no passphrase, for its
/// the ledger file, the first file of an older build that it names: it comes from an older build,
/// which kept the ledger in a file of its own. Break: take an archive that names that file.
#[test]
fn an_archive_of_b924d293d_is_refused_as_one_of_an_older_build() {
    let archive = fixture();
    let manifest = manifest_of(&archive).unwrap();
    assert!(manifest.encryption.as_ref().unwrap().keys.is_none());
    let old = tadoru_core::Secret::new(FIXTURE_PASSPHRASE);
    let error = refusal(stage(&archive, "0.1.0", Some(&old)));
    assert!(
        error.contains(NO_MAC_REFUSAL) && error.contains("--without-mac"),
        "{error}"
    );

    let older = format!(
        "{} is the file of the ledger of an older build",
        crate::older_build::CONTROL
    );
    let before = runs();
    let error = refusal(stage_with(
        &archive,
        "0.1.0",
        Some(&old),
        WithoutMac::Accept,
    ));
    assert_eq!(runs(), before + 1);
    assert!(
        error.contains(&older) && error.contains("comes from an older build"),
        "{error}"
    );
    let error = refusal(stage(&archive, "0.1.0", None));
    assert!(error.contains(&older), "{error}");
}

/// An archive whose manifest names the file of the accounts of an older build, and
/// not the ledger file, is refused as one of an older build, with words that name the file of the
/// accounts. Break: drop the check of that file.
#[test]
fn an_archive_that_names_the_older_file_of_the_accounts_is_refused() {
    let (dir, _what, archive, backed) = written_at(CHEAP);
    let crafted = dir.path().join("crafted.tar.gz");
    let mut manifest = backed.manifest.clone();
    manifest
        .entries
        .iter_mut()
        .find(|entry| entry.path == accounts_entry())
        .unwrap()
        .path = PathBuf::from(crate::older_build::AUTH);
    assert!(
        manifest
            .entries
            .iter()
            .all(|entry| entry.path != Path::new(crate::older_build::CONTROL))
    );
    changed(&archive, &crafted, |name, bytes| match name {
        MANIFEST => Some(text_of(&manifest)),
        _ => Some(bytes),
    });
    let error = refusal(stage(&crafted, "0.1.0", None));
    assert!(
        error.contains(&format!(
            "{} is the file of the accounts of an older build",
            crate::older_build::AUTH
        )) && error.contains("comes from an older build"),
        "{error}"
    );
}

/// The fingerprint of the mark of a restore of an old archive does not move with the upgrade: the
/// manifest written again is the compact form of its own bytes, with no `keys`. Break: write
/// `keys: null` for an old manifest.
#[test]
fn the_fingerprint_of_an_old_manifest_is_unchanged() {
    let head = Head::read(flate2::read::GzDecoder::new(
        std::fs::File::open(fixture()).unwrap(),
    ))
    .unwrap();
    let mut compact = Vec::new();
    let mut quoted = false;
    let mut escaped = false;
    for &byte in &head.text {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b' ' | b'\n' if !quoted => continue,
            _ => {}
        }
        compact.push(byte);
    }
    assert_eq!(serde_json::to_vec(&head.manifest).unwrap(), compact);
}

/// A downgrade: a new archive with its keys and its MAC removed. With its sealed files it does not
/// open with the old key, even where the restore accepts no MAC; with them gone it is refused by
/// default, and stages only with `WithoutMac::Accept`. Break: take an archive with no MAC by
/// default.
#[test]
fn a_removed_mac_is_refused() {
    let (dir, _what, archive, backed) = written_at(CHEAP);
    let crafted = dir.path().join("crafted.tar.gz");
    let mut manifest = backed.manifest.clone();
    manifest.encryption.as_mut().unwrap().keys = None;
    changed(&archive, &crafted, |name, bytes| match name {
        MANIFEST => Some(text_of(&manifest)),
        MANIFEST_MAC => None,
        _ => Some(bytes),
    });
    assert!(refusal(stage(&crafted, "0.1.0", Some(&passphrase()))).contains(NO_MAC_REFUSAL));
    let error = refusal(stage_with(
        &crafted,
        "0.1.0",
        Some(&passphrase()),
        WithoutMac::Accept,
    ));
    assert!(
        error.contains("does not open this archive's secrets"),
        "{error}"
    );

    manifest.encryption = None;
    manifest.entries.retain(|entry| !entry.encrypted);
    changed(&archive, &crafted, |name, bytes| match name {
        MANIFEST => Some(text_of(&manifest)),
        MANIFEST_MAC => None,
        _ if name.starts_with("state/secrets") => None,
        _ if Path::new(name) == Path::new("state").join(accounts_entry()) => None,
        _ => Some(bytes),
    });
    assert!(refusal(stage(&crafted, "0.1.0", Some(&passphrase()))).contains(NO_MAC_REFUSAL));
    let staged = stage_with(&crafted, "0.1.0", Some(&passphrase()), WithoutMac::Accept).unwrap();
    assert_eq!(staged.checked, Checked::NoMac);
}

/// `WithoutMac::Accept` never passes a MAC that is there and does not match. Break: skip the
/// check where the restore accepts no MAC.
#[test]
fn accepting_no_mac_still_checks_a_mac_that_is_there() {
    let (dir, _what, archive, backed) = written_at(CHEAP);
    let mut manifest = backed.manifest.clone();
    manifest.revision = Revision::new(manifest.revision.value() + 1);
    let crafted = dir.path().join("crafted.tar.gz");
    changed(&archive, &crafted, |name, bytes| match name {
        MANIFEST => Some(text_of(&manifest)),
        _ => Some(bytes),
    });
    let error = refusal(stage_with(
        &crafted,
        "0.1.0",
        Some(&passphrase()),
        WithoutMac::Accept,
    ));
    assert!(error.contains(MAC_REFUSAL), "{error}");
}

/// The refusal of an archive with no MAC comes before the staging: a manifest whose sizes add up
/// past any number, which the bound of the unpack refuses, gets the refusal of the MAC instead.
/// Break: decide after the unpack.
#[test]
fn an_archive_with_no_mac_is_refused_before_it_is_staged() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = Manifest {
        version: String::from("0.1.0"),
        revision: Revision::new(1),
        created: UnixSeconds::new(0),
        encryption: None,
        entries: (0..3)
            .map(|at| Entry {
                path: PathBuf::from(format!("generations/1/{at}.toml")),
                bytes: u64::MAX / 2,
                blake3: String::from("00"),
                encrypted: false,
            })
            .collect(),
        telemetry_copied_at: None,
        node: None,
    };
    let crafted = dir.path().join("crafted.tar.gz");
    packed(&crafted, &[(String::from(MANIFEST), text_of(&manifest))]);
    let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
    assert!(error.contains(NO_MAC_REFUSAL), "{error}");
    let error = refusal(stage(&crafted, "0.1.0", None));
    assert!(
        error.contains("more bytes than a number can hold"),
        "{error}"
    );
}

/// A MAC beside a manifest with no keys is refused, with a passphrase and without. Break: ignore
/// such a MAC.
#[test]
fn a_mac_beside_a_manifest_without_keys_is_refused() {
    let (dir, _what, archive, backed) = written_at(CHEAP);
    let mut manifest = backed.manifest.clone();
    manifest.encryption.as_mut().unwrap().keys = None;
    let crafted = dir.path().join("crafted.tar.gz");
    changed(&archive, &crafted, |name, bytes| match name {
        MANIFEST => Some(text_of(&manifest)),
        _ => Some(bytes),
    });
    for passphrase in [Some(passphrase()), None] {
        let error = refusal(stage(&crafted, "0.1.0", passphrase.as_ref()));
        assert!(error.contains("its manifest names no keys"), "{error}");
    }
}

/// An entry that the manifest does not list is refused before anything reads the staged files:
/// another generation, another file of a generation, an empty directory, and a name of a listed
/// file in another case. Two entries at one listed path stage only where the last is the listed
/// file. Break: let the walk pass an unlisted entry.
#[test]
fn an_unlisted_entry_is_refused() {
    let (dir, _what, archive, _backed) = written_at(CHEAP);
    let entries: Vec<(String, Vec<u8>)> = entries_of(&archive)
        .into_iter()
        .map(|(name, _, bytes)| (name, bytes))
        .collect();
    let crafted = dir.path().join("crafted.tar.gz");
    for extra in [
        "state/generations/2/server.toml",
        "state/generations/1/clients.toml",
        "state/generations/1/Server.toml",
    ] {
        let mut more = entries.clone();
        more.push((String::from(extra), b"# planted\n".to_vec()));
        packed(&crafted, &more);
        let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
        assert!(
            error.contains("is in the archive and not in its manifest"),
            "{extra}: {error}"
        );
    }
    let mut writing = tar::Builder::new(Vec::new());
    for (name, bytes) in &entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        writing.append_data(&mut header, name, &bytes[..]).unwrap();
    }
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o750);
    header.set_cksum();
    writing
        .append_data(&mut header, "state/generations/3/", &[][..])
        .unwrap();
    let mut gzip = flate2::write::GzEncoder::new(
        std::fs::File::create(&crafted).unwrap(),
        flate2::Compression::default(),
    );
    std::io::Write::write_all(&mut gzip, &writing.into_inner().unwrap()).unwrap();
    gzip.finish().unwrap();
    let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
    assert!(
        error.contains("generations/3 is in the archive and not in its manifest"),
        "{error}"
    );

    let server = "state/generations/1/server.toml";
    let genuine = entries
        .iter()
        .find(|(name, _)| name == server)
        .unwrap()
        .1
        .clone();
    for (first, last, stages) in [
        (b"# planted\n".to_vec(), genuine.clone(), true),
        (genuine, b"# planted\n".to_vec(), false),
    ] {
        let mut twice = entries.clone();
        twice.retain(|(name, _)| name != server);
        twice.push((String::from(server), first));
        twice.push((String::from(server), last));
        packed(&crafted, &twice);
        let staged = stage(&crafted, "0.1.0", Some(&passphrase()));
        assert_eq!(staged.is_ok(), stages, "{staged:?}");
    }
}

/// The MAC covers what the archive lists and not its framing: the files after the head in another
/// order stage, and so does a tar with no end blocks. A cut inside a listed file is refused, and
/// so is a gzip stream cut inside its data. Break: none; this states the rule.
#[test]
fn the_mac_covers_the_listed_files_and_not_the_framing() {
    let (dir, _what, archive, _backed) = written_at(CHEAP);
    let mut entries: Vec<(String, Vec<u8>)> = entries_of(&archive)
        .into_iter()
        .map(|(name, _, bytes)| (name, bytes))
        .collect();
    let crafted = dir.path().join("crafted.tar.gz");
    entries[2..].reverse();
    packed(&crafted, &entries);
    stage(&crafted, "0.1.0", Some(&passphrase())).unwrap();

    let tar = tar_of(&entries);
    let compress = |bytes: &[u8]| {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gzip, bytes).unwrap();
        gzip.finish().unwrap()
    };
    // No end blocks: the two blocks of zeros, and the padding of the builder to its record.
    let last = tar.iter().rposition(|byte| *byte != 0).unwrap();
    let unended = &tar[..last.div_ceil(512) * 512];
    std::fs::write(&crafted, compress(unended)).unwrap();
    stage(&crafted, "0.1.0", Some(&passphrase())).unwrap();

    let cut = &tar[..tar.len() - 2048];
    std::fs::write(&crafted, compress(cut)).unwrap();
    assert!(stage(&crafted, "0.1.0", Some(&passphrase())).is_err());

    let whole = compress(&tar);
    std::fs::write(&crafted, &whole[..whole.len() / 2]).unwrap();
    assert!(stage(&crafted, "0.1.0", Some(&passphrase())).is_err());
}

/// The key schedule against vectors that another implementation computed: HKDF-SHA256 with an
/// empty salt and the two labels, and HMAC-SHA256 with the key of the MAC, from Python's `hmac`
/// and `hashlib` (`/tmp/tadoru-review/archive-mac/scripts/vectors.py`, which reproduces RFC 5869
/// test case 3). Argon2id against RFC 9106 section 5.3, and the two settings of an archive pinned,
/// so an update of the crate that changes either fails here. Break: change a label, its length,
/// or the salt of HKDF.
#[test]
fn the_key_schedule_matches_its_vectors() {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};

    let made: [u8; 32] = std::array::from_fn(|at| u8::try_from(at).unwrap());
    let (seal, mac) = split(&made).unwrap();
    assert_eq!(
        mac::hex(&seal[..]),
        "8af8be34945da369f082beb8ea48376f40481e90d7e805ea189111541d6e23bd"
    );
    assert_eq!(
        mac::hex(&mac[..]),
        "408605eff6e5ab94268d5c2bc4f19b956f0fcd4300f2229d3e8a0fd998e8018c"
    );
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &mac[..]);
    assert_eq!(
        mac::hex(ring::hmac::sign(&key, br#"{"version":"0.1.0"}"#).as_ref()),
        "5228250b4c313459db1585584ae671020f776ac13da0db84b72b39168a9c0288"
    );

    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(AssociatedData::new(&[4u8; 12]).unwrap())
        .build()
        .unwrap();
    let mut tag = [0u8; 32];
    Argon2::new_with_secret(&[3u8; 8], Algorithm::Argon2id, Version::V0x13, params)
        .unwrap()
        .hash_password_into(&[1u8; 32], &[2u8; 16], &mut tag)
        .unwrap();
    assert_eq!(
        mac::hex(&tag),
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );

    let salt = "000102030405060708090a0b0c0d0e0f";
    for (cost, pinned) in [
        (
            Cost::ARCHIVE,
            "db98da9afae217a5e2075b3322d7b3ce0267ecac734c24dc0021c49fdf43b442",
        ),
        (
            Cost::BEFORE_KEYS,
            "b9b083edf3f674ecc805163cf7327f68f2fe946d790f65ffde9bc3143d7b905a",
        ),
    ] {
        assert_eq!(
            mac::hex(&cost.run(&passphrase(), salt).unwrap()[..]),
            pinned,
            "{cost:?}"
        );
    }
    assert_eq!(
        (
            Cost::BEFORE_KEYS.memory_kib,
            Cost::BEFORE_KEYS.passes,
            Cost::BEFORE_KEYS.lanes
        ),
        (19_456, 2, 1)
    );
}

/// The files of the fuzz target `archive_head`, written where somebody asks for them:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p state seeds`. The seeds are heads of archives that a
/// backup writes, with a passphrase and without one, and the head of the archive of b924d293d. The
/// salt and the MAC are new at each backup, so a seed is not compared with a new one: each seed
/// reads, and each regression is refused for its reason.
#[test]
fn seeds_for_the_head() {
    let fuzz = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    // The manifest and the entry after it, which the reader reads the header of alone, so its
    // bytes are cut to keep the seed small.
    let head_of_archive = |archive: &Path| {
        let entries: Vec<(String, Vec<u8>)> = entries_of(archive)
            .into_iter()
            .take(2)
            .map(|(name, _, mut bytes)| {
                if name != MANIFEST && name != MANIFEST_MAC {
                    bytes.truncate(16);
                }
                (name, bytes)
            })
            .collect();
        tar_of(&entries)
    };
    let manifest_alone =
        |manifest: &Manifest| tar_of(&[(String::from(MANIFEST), text_of(manifest))]);
    let (_dir, mut what, archive, signed) = written_at(CHEAP);
    let plain_archive = archive.with_extension("plain.tar.gz");
    std::fs::remove_dir_all(what.state_root.join("secrets")).unwrap();
    what.passphrase = None;
    write(&what, &plain_archive).unwrap();
    let mut unkeyed = signed.manifest.clone();
    unkeyed.encryption.as_mut().unwrap().keys = None;
    let mac = entries_of(&archive)[1].2.clone();
    // A PAX header that says 9 MiB, cut short after its first bytes.
    let mut header = tar::Header::new_ustar();
    header.set_path("pax").unwrap();
    header.set_entry_type(tar::EntryType::XHeader);
    header.set_size(9 * 1024 * 1024);
    header.set_cksum();
    let pax = [header.as_bytes(), &b"9437203 comment=x"[..]].concat();
    let regressions: [(&str, Vec<u8>, &str); 5] = [
        (
            "a-payload-first",
            tar_of(&[
                (String::from("payload"), vec![0; 1024]),
                (String::from(MANIFEST), text_of(&signed.manifest)),
            ]),
            "its first entry is not manifest.json",
        ),
        (
            "keys-and-no-mac",
            manifest_alone(&signed.manifest),
            "names keys and no manifest.mac follows it",
        ),
        (
            "a-mac-and-no-keys",
            tar_of(&[
                (String::from(MANIFEST), text_of(&unkeyed)),
                (String::from(MANIFEST_MAC), mac.clone()),
            ]),
            "its manifest names no keys",
        ),
        (
            "a-mac-in-upper-case",
            tar_of(&[
                (String::from(MANIFEST), text_of(&signed.manifest)),
                (String::from(MANIFEST_MAC), mac.to_ascii_uppercase()),
            ]),
            "is not 64 lowercase hexadecimal digits",
        ),
        ("a-pax-header-cut-short", pax, "reading the archive"),
    ];
    let seeds = [
        ("signed", head_of_archive(&archive)),
        ("plain", head_of_archive(&plain_archive)),
        ("b924d293d", head_of_archive(&fixture())),
    ];
    if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
        for (directory, files) in [
            (
                "seeds/archive_head",
                seeds
                    .iter()
                    .map(|(name, bytes)| (*name, bytes))
                    .collect::<Vec<_>>(),
            ),
            (
                "regressions/archive_head",
                regressions
                    .iter()
                    .map(|(name, bytes, _)| (*name, bytes))
                    .collect(),
            ),
        ] {
            let directory = fuzz.join(directory);
            std::fs::create_dir_all(&directory).unwrap();
            for (name, bytes) in files {
                std::fs::write(directory.join(name), bytes).unwrap();
            }
        }
    }
    for (name, _) in &seeds {
        let seed = std::fs::read(fuzz.join("seeds/archive_head").join(name)).unwrap();
        Head::read(&seed[..]).unwrap_or_else(|error| panic!("the seed {name}: {error}"));
    }
    for (name, bytes, words) in &regressions {
        // The file as written, and the input as this run builds it, with a new salt and MAC.
        let file = std::fs::read(fuzz.join("regressions/archive_head").join(name)).unwrap();
        for input in [&file, bytes] {
            let error = Head::read(&input[..]).expect_err(name).to_string();
            assert!(error.contains(words), "{name}: {error}");
        }
    }
}

/// A GNU sparse entry in place of a listed file, under a genuine manifest and its MAC, is refused
/// before it is unpacked: it stores a few bytes, which the bound of the unpack counts, and
/// unpacks to as many as its header says, which a checksum would read whole. No file is read for
/// its checksum. Break: unpack every kind of entry.
#[test]
fn a_sparse_entry_is_refused_before_it_is_unpacked() {
    let (dir, _what, archive, _backed) = written_at(CHEAP);
    let server = "state/generations/1/server.toml";
    let real: u64 = 256 * 1024 * 1024;
    let mut header = tar::Header::new_gnu();
    header.set_path(server).unwrap();
    header.set_mode(0o640);
    header.set_entry_type(tar::EntryType::GNUSparse);
    header.set_size(512);
    let octal = |value: u64| -> [u8; 12] {
        let text = format!("{value:011o}\0");
        text.as_bytes().try_into().unwrap()
    };
    let gnu = header.as_gnu_mut().unwrap();
    gnu.realsize = octal(real);
    gnu.sparse[0].offset = octal(real - 512);
    gnu.sparse[0].numbytes = octal(512);
    header.set_cksum();
    let sparse = [header.as_bytes().to_vec(), vec![7u8; 512]].concat();
    let mut stream = Vec::new();
    for (name, kind, bytes) in entries_of(&archive) {
        match name.as_str() {
            _ if name == server => stream.extend_from_slice(&sparse),
            _ => stream.extend_from_slice(&raw_entry(&name, kind, &bytes)),
        }
    }
    stream.extend_from_slice(&[0u8; 1024]);
    let crafted = dir.path().join("crafted.tar.gz");
    let mut gzip = flate2::write::GzEncoder::new(
        std::fs::File::create(&crafted).unwrap(),
        flate2::Compression::default(),
    );
    std::io::Write::write_all(&mut gzip, &stream).unwrap();
    gzip.finish().unwrap();
    let before = hooks::CHECKSUM_READS.with(std::cell::Cell::get);
    let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
    assert!(
        error.contains(&format!(
            "{} is an entry of the kind GNUSparse, which no backup writes",
            &server["state/".len()..]
        )),
        "{error}"
    );
    assert_eq!(
        hooks::CHECKSUM_READS.with(std::cell::Cell::get),
        before,
        "a file was read"
    );
}

/// A listed file of another length than the signed manifest says is refused before it is read
/// for its checksum. Break: hash first, and the refusal is that of the checksum.
#[test]
fn a_file_of_another_length_is_refused_before_its_checksum() {
    let (dir, _what, archive, _backed) = written_at(CHEAP);
    let server = "state/generations/1/server.toml";
    let crafted = dir.path().join("crafted.tar.gz");
    changed(&archive, &crafted, |name, mut bytes| {
        if name == server {
            bytes.push(b'\n');
        }
        Some(bytes)
    });
    let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
    assert!(error.contains("generations/1/server.toml is"), "{error}");
    assert!(error.contains("bytes, and the manifest says"), "{error}");
}

/// An archive that a backup wrote with no passphrase, restored with one, is refused, and the
/// refusal names that cause first. Break: drop the words.
#[test]
fn a_plain_archive_restored_with_a_passphrase_names_its_cause() {
    let (dir, mut what) = a_server();
    std::fs::remove_dir_all(what.state_root.join("secrets")).unwrap();
    what.passphrase = None;
    let archive = dir.path().join("plain.tar.gz");
    write(&what, &archive).unwrap();
    let error = refusal(stage(&archive, "0.1.0", Some(&passphrase())));
    assert!(error.contains(NO_MAC_REFUSAL), "{error}");
    assert!(
        error.contains("it was written without a passphrase"),
        "{error}"
    );
}

/// The MAC is checked before anything past the head is needed: with the MAC of the old manifest,
/// sizes that no number can sum get the refusal of the MAC, and so does a stream cut right after
/// the MAC. Break: compute the bound of the unpack, or read past the head, first.
#[test]
fn the_mac_is_checked_before_anything_past_the_head() {
    let (dir, _what, archive, backed) = written_at(CHEAP);
    let crafted = dir.path().join("crafted.tar.gz");
    let mut manifest = backed.manifest.clone();
    for entry in &mut manifest.entries {
        entry.bytes = u64::MAX / 2;
    }
    changed(&archive, &crafted, |name, bytes| match name {
        MANIFEST => Some(text_of(&manifest)),
        _ => Some(bytes),
    });
    let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
    assert!(error.contains(MAC_REFUSAL), "{error}");

    let mut manifest = backed.manifest.clone();
    manifest.revision = Revision::new(manifest.revision.value() + 1);
    let mac = entries_of(&archive)[1].2.clone();
    let head = [
        raw_entry(MANIFEST, tar::EntryType::Regular, &text_of(&manifest)),
        raw_entry(MANIFEST_MAC, tar::EntryType::Regular, &mac),
        vec![b'x'; 100],
    ]
    .concat();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gzip, &head).unwrap();
    let compressed = gzip.finish().unwrap();
    // No trailer: the stream stops right after the bytes of the head.
    std::fs::write(&crafted, &compressed[..compressed.len() - 8]).unwrap();
    let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
    assert!(error.contains(MAC_REFUSAL), "{error}");
}

/// A link entry of `kind` at `name`, which points at `target`.
fn link_entry(name: &str, kind: tar::EntryType, target: &str) -> Vec<u8> {
    let mut header = tar::Header::new_gnu();
    header.set_path(name).unwrap();
    header.set_entry_type(kind);
    header.set_link_name(target).unwrap();
    header.set_size(0);
    header.set_mode(0o600);
    header.set_cksum();
    header.as_bytes().to_vec()
}

/// The entries of `archive` again, as `change` rewrites each into the stream, compressed at `to`,
/// with the manifest and its MAC as they are.
fn repacked(
    archive: &Path,
    to: &Path,
    mut change: impl FnMut(&str, tar::EntryType, &[u8], &mut Vec<u8>),
) {
    let mut stream = Vec::new();
    for (name, kind, bytes) in entries_of(archive) {
        change(&name, kind, &bytes, &mut stream);
    }
    stream.extend_from_slice(&[0u8; 1024]);
    let mut gzip = flate2::write::GzEncoder::new(
        std::fs::File::create(to).unwrap(),
        flate2::Compression::default(),
    );
    std::io::Write::write_all(&mut gzip, &stream).unwrap();
    gzip.finish().unwrap();
}

/// Under its genuine manifest and MAC, an archive with a link is refused before `tar` writes it:
/// a hard link in place of one of two equal listed files, which passes their sizes and their
/// checksums; a symbolic link that points out of the staging directory; and a symbolic link at a
/// listed name that a later entry overwrites, which leaves no trace once unpacked.
/// Breaks: let a hard link through, or a symbolic link.
#[test]
fn a_link_is_refused_before_it_is_unpacked() {
    let (dir, what) = a_server();
    let server = what.state_root.join("generations/1/server.toml");
    std::fs::copy(&server, what.state_root.join("generations/1/twin.toml")).unwrap();
    let archive = dir.path().join("backup.tar.gz");
    WRITE_COST.with(|set| set.set(Some(CHEAP)));
    write(&what, &archive).unwrap();
    WRITE_COST.with(|set| set.set(None));
    let crafted = dir.path().join("crafted.tar.gz");
    let plain = |name: &str, kind, bytes: &[u8], stream: &mut Vec<u8>| {
        stream.extend_from_slice(&raw_entry(name, kind, bytes));
    };
    // The control: the same entries, packed again, stage.
    repacked(&archive, &crafted, plain);
    stage(&crafted, "0.1.0", Some(&passphrase())).unwrap();

    let twin = "state/generations/1/twin.toml";
    let server = "state/generations/1/server.toml";
    repacked(&archive, &crafted, |name, kind, bytes, stream| match name {
        _ if name == twin => {
            stream.extend_from_slice(&link_entry(twin, tar::EntryType::Link, server));
        }
        _ => plain(name, kind, bytes, stream),
    });
    let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
    assert!(
        error.contains(&format!(
            "{} is a hard link, which no backup writes",
            &twin["state/".len()..]
        )),
        "{error}"
    );

    let outside = dir.path().join("outside");
    std::fs::write(&outside, b"outside the staging directory").unwrap();
    let outside = outside.display().to_string();
    for (case, before_the_file) in [("out of the staging", false), ("overwritten", true)] {
        let link = match before_the_file {
            true => server.to_string(),
            false => String::from("state/generations/1/out"),
        };
        let mut placed = false;
        repacked(&archive, &crafted, |name, kind, bytes, stream| {
            if name.starts_with("state/") && !placed {
                stream.extend_from_slice(&link_entry(&link, tar::EntryType::Symlink, &outside));
                placed = true;
            }
            plain(name, kind, bytes, stream);
        });
        let error = refusal(stage(&crafted, "0.1.0", Some(&passphrase())));
        assert!(
            error.contains(&format!(
                "{} is a link, which no backup writes",
                &link["state/".len()..]
            )),
            "{case}: {error}"
        );
    }
}
