//! The MAC over the manifest of an archive with a passphrase, its keys, and the policy for an
//! archive without one (ADR-375, task 44 of `11-console-parity/10-audit-fixes.md`).

use super::mac::{Cost, split};
use super::tests::PASSPHRASE;
use super::*;

fn passphrase() -> tadoru_core::Secret {
    tadoru_core::Secret::new(PASSPHRASE)
}

/// The text of a manifest, written as a backup writes it.
fn text_of(manifest: &Manifest) -> Vec<u8> {
    serde_json::to_vec_pretty(manifest).unwrap()
}

/// The head is read within [`HEAD_LIMIT`] bytes of the decompressed stream, whatever its headers
/// say: a GNU long name of 9 MiB before the manifest, a PAX header of 9 MiB before it, and one
/// between the manifest and its MAC, each refused with no read past the limit (AM-A-003). Break:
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
        revision: 1,
        created: 0,
        encryption: None,
        entries: Vec::new(),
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
