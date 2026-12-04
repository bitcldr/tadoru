//! The tests of the keys and the HMAC of TSIG. Every expected MAC is a literal of RFC 2202 or RFC
//! 4231, and every length one of RFC 8945, written by hand.

use dns_proto::Name;

use super::mac::TsigHmac;
use super::{
    TsigAlgorithm, TsigFileFault, TsigKey, TsigKeyProblem, TsigKeys, TsigMac, TsigNotAdded,
};

/// `TsigMac` has no `PartialEq`, with itself or with octets, so no caller can compare a MAC with
/// `==`. One blanket impl of a trait for every type, and one more for every type with each form
/// of `PartialEq`, each under a marker type of its own, make the path below ambiguous, and so a
/// compile error, the day `TsigMac` gains any of those forms.
const _: () = {
    trait AmbiguousIfEq<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfEq<()> for T {}
    impl<T: ?Sized + PartialEq> AmbiguousIfEq<u8> for T {}
    impl<T: ?Sized + PartialEq<[u8]>> AmbiguousIfEq<u16> for T {}
    impl<T: ?Sized + PartialEq<&'static [u8]>> AmbiguousIfEq<u32> for T {}
    let _ = <TsigMac as AmbiguousIfEq<_>>::some_item;
};

/// The octets of a hexadecimal literal. A test literal only, so a bad digit is a panic.
fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(digits.len() % 2, 0, "an even count of digits in {text}");
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ASCII digits");
            u8::from_str_radix(pair, 16).expect("a hexadecimal digit")
        })
        .collect()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name of a test")
}

/// The full MAC of `data` under `secret`, fed in one piece.
fn mac(algorithm: TsigAlgorithm, secret: &[u8], data: &[u8]) -> Vec<u8> {
    let mut hmac = TsigHmac::keyed(algorithm, secret);
    hmac.update(data);
    hmac.finish().full().to_vec()
}

/// A key name of exactly `octets` octets in wire format, from labels of `a` of 63 octets at most.
fn name_of_octets(octets: usize) -> Name<'static> {
    // Each label takes its length and its octets, and the root takes one octet.
    let mut left = octets - 1;
    let mut labels = Vec::new();
    while left > 0 {
        let label = (left - 1).min(63);
        labels.push("a".repeat(label));
        left -= label + 1;
    }
    let made = name(&labels.join("."));
    assert_eq!(
        made.wire_len(),
        octets,
        "the helper made the length it was asked for"
    );
    made
}

/// The seven cases of RFC 2202 section 3, HMAC-SHA-1.
///
/// Cases 6 and 7 take a key of 80 octets, longer than the block of 64, which HMAC hashes first.
/// Break: key `HmacSha1` with SHA-256 in `TsigHmac::keyed`, or feed nothing in `update`.
#[test]
fn hmac_sha1_meets_the_vectors_of_rfc_2202() {
    let cases: [(Vec<u8>, Vec<u8>, &str); 7] = [
        (
            vec![0x0b; 20],
            b"Hi There".to_vec(),
            "b617318655057264e28bc0b6fb378c8ef146be00",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        ),
        (
            vec![0xaa; 20],
            vec![0xdd; 50],
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
        ),
        (
            hex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
            vec![0xcd; 50],
            "4c9007f4026250c6bc8414f9bf50c86c2d7235da",
        ),
        (
            vec![0x0c; 20],
            b"Test With Truncation".to_vec(),
            "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data".to_vec(),
            "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
        ),
    ];
    for (number, (secret, data, digest)) in cases.iter().enumerate() {
        for algorithm in [TsigAlgorithm::HmacSha1, TsigAlgorithm::HmacSha1Trunc96] {
            assert_eq!(
                mac(algorithm, secret, data),
                hex(digest),
                "case {} of RFC 2202, {}",
                number + 1,
                algorithm.name()
            );
        }
    }
}

/// The key and the data of RFC 4231 sections 4.2 to 4.8, the six cases with a full output.
fn rfc_4231_inputs() -> [(u8, Vec<u8>, Vec<u8>); 6] {
    [
        (1, vec![0x0b; 20], b"Hi There".to_vec()),
        (
            2,
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
        ),
        (3, vec![0xaa; 20], vec![0xdd; 50]),
        (
            4,
            hex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
            vec![0xcd; 50],
        ),
        (
            6,
            vec![0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
        ),
        (
            7,
            vec![0xaa; 131],
            b"This is a test using a larger than block-size key and a larger than block-size \
              data. The key needs to be hashed before being used by the HMAC algorithm."
                .to_vec(),
        ),
    ]
}

/// Cases 1 to 4, 6 and 7 of RFC 4231 for HMAC-SHA-224, -256, -384 and -512, each under the full
/// form and the truncated form of its hash, which compute the same output.
///
/// Cases 6 and 7 take a key of 131 octets, longer than every block, which HMAC hashes first.
/// Break: swap the states of SHA-384 and SHA-512 in `TsigHmac::keyed`.
#[test]
fn hmac_sha2_meets_the_vectors_of_rfc_4231() {
    let digests: [(TsigAlgorithm, TsigAlgorithm, [&str; 6]); 4] = [
        (
            TsigAlgorithm::HmacSha224,
            TsigAlgorithm::HmacSha224,
            [
                "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
                "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44",
                "7fb3cb3588c6c1f6ffa9694d7d6ad2649365b0c1f65d69d1ec8333ea",
                "6c11506874013cac6a2abc1bb382627cec6a90d86efc012de7afec5a",
                "95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e",
                "3a854166ac5d9f023f54d517d0b39dbd946770db9c2b95c9f6f565d1",
            ],
        ),
        (
            TsigAlgorithm::HmacSha256,
            TsigAlgorithm::HmacSha256Trunc128,
            [
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ],
        ),
        (
            TsigAlgorithm::HmacSha384,
            TsigAlgorithm::HmacSha384Trunc192,
            [
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
                 faea9ea9076ede7f4af152e8b2fa9cb6",
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
                 8e2240ca5e69e2c78b3239ecfab21649",
                "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b\
                 2a5ab39dc13814b94e3ab6e101a34f27",
                "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e\
                 6801dd23c4a7d679ccf8a386c674cffb",
                "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c6\
                 0c2ef6ab4030fe8296248df163f44952",
                "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5\
                 a678cc31e799176d3860e6110c46523e",
            ],
        ),
        (
            TsigAlgorithm::HmacSha512,
            TsigAlgorithm::HmacSha512Trunc256,
            [
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
                 daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
                 9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
                "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39\
                 bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
                "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db\
                 a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
                 6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
                "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944\
                 b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
            ],
        ),
    ];
    for (full, truncated, expected) in digests {
        for ((number, secret, data), digest) in rfc_4231_inputs().iter().zip(expected) {
            for algorithm in [full, truncated] {
                assert_eq!(
                    mac(algorithm, secret, data),
                    hex(digest),
                    "case {number} of RFC 4231, {}",
                    algorithm.name()
                );
            }
        }
    }
}

/// The input fed in two pieces at every cut gives the MAC of the whole, so the feed of a stream
/// in pieces signs what one piece signs.
/// Break: drop every call of `update` but the first.
#[test]
fn a_feed_in_pieces_gives_the_mac_of_the_whole() {
    let data = b"what do ya want for nothing?";
    for cut in 0..=data.len() {
        let mut hmac = TsigHmac::keyed(TsigAlgorithm::HmacSha256, b"Jefe");
        hmac.update(&data[..cut]);
        hmac.update(&data[cut..]);
        assert_eq!(
            hmac.finish().full(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            "cut at {cut}"
        );
    }
}

/// Case 5 of RFC 4231, the truncation to 128 bits, under each hash of SHA-2, and case 5 of RFC
/// 2202 for `hmac-sha1-96`.
///
/// A key sends its `mac_len` octets. The 16 octets of case 5 match where the RFC takes 16 octets
/// for that hash (SHA-224 and SHA-256), and match nothing for SHA-384 and SHA-512, whose fewest
/// are 24 and 32.
/// Break: `shortest_mac_len` gives 10 for every hash, or `for_wire` gives the full output.
#[test]
fn the_truncated_forms_meet_test_case_5() {
    let secret = [0x0c; 20];
    let data = b"Test With Truncation";
    let cases: [(TsigAlgorithm, &str, bool); 4] = [
        (
            TsigAlgorithm::HmacSha224,
            "0e2aea68a90c8d37c988bcdb9fca6fa8",
            true,
        ),
        (
            TsigAlgorithm::HmacSha256Trunc128,
            "a3b6167473100ee06e0c796c2955552b",
            true,
        ),
        (
            TsigAlgorithm::HmacSha384Trunc192,
            "3abf34c3503b2a23a46efc619baef897",
            false,
        ),
        (
            TsigAlgorithm::HmacSha512Trunc256,
            "415fad6271580a531d4179bc891d87a6",
            false,
        ),
    ];
    for (algorithm, first_16, taken) in cases {
        let mut hmac = TsigHmac::keyed(algorithm, &secret);
        hmac.update(data);
        let made = hmac.finish();
        assert!(
            made.full().starts_with(&hex(first_16)),
            "{}",
            algorithm.name()
        );
        assert_eq!(made.matches(&hex(first_16)), taken, "{}", algorithm.name());
    }

    // The sent forms of SHA-256, SHA-384 and SHA-512 begin with the octets of case 5, at their
    // own length.
    for (algorithm, sent) in [
        (TsigAlgorithm::HmacSha256Trunc128, 16),
        (TsigAlgorithm::HmacSha384Trunc192, 24),
        (TsigAlgorithm::HmacSha512Trunc256, 32),
    ] {
        let mut hmac = TsigHmac::keyed(algorithm, &secret);
        hmac.update(data);
        let made = hmac.finish();
        assert_eq!(made.for_wire().len(), sent, "{}", algorithm.name());
        assert_eq!(
            made.for_wire(),
            &made.full()[..sent],
            "{}",
            algorithm.name()
        );
        assert!(made.matches(made.for_wire()), "{}", algorithm.name());
    }
    let mut sha256 = TsigHmac::keyed(TsigAlgorithm::HmacSha256Trunc128, &secret);
    sha256.update(data);
    assert_eq!(
        sha256.finish().for_wire(),
        hex("a3b6167473100ee06e0c796c2955552b")
    );

    // RFC 2202 case 5, digest-96.
    let mut sha1 = TsigHmac::keyed(TsigAlgorithm::HmacSha1Trunc96, &secret);
    sha1.update(data);
    let made = sha1.finish();
    assert_eq!(made.for_wire(), hex("4c1a03424b55e07fe7f27be1"));
    assert!(made.matches(&hex("4c1a03424b55e07fe7f27be1")));
    assert!(!made.matches(&hex("4c1a03424b55e07fe7f27be0")));
    // The full form sends the full output, and its compare takes the truncation of the RFC: the
    // policy of the key that refuses it is a later step.
    let mut full = TsigHmac::keyed(TsigAlgorithm::HmacSha1, &secret);
    full.update(data);
    let made = full.finish();
    assert_eq!(
        made.for_wire(),
        hex("4c1a03424b55e07fe7f27be1d58bb9324a9a5a04")
    );
    assert!(made.matches(&hex("4c1a03424b55e07fe7f27be1")));
}

/// The lengths of RFC 8945 section 6 table 3 and section 5.2.2.1, for each algorithm.
/// Break: give `hmac-sha224` the output of SHA-256, or 10 as the fewest octets of every hash.
#[test]
fn each_algorithm_has_the_lengths_of_the_rfc() {
    let table: [(TsigAlgorithm, usize, usize, usize); 9] = [
        (TsigAlgorithm::HmacSha1, 20, 20, 10),
        (TsigAlgorithm::HmacSha1Trunc96, 20, 12, 10),
        (TsigAlgorithm::HmacSha224, 28, 28, 14),
        (TsigAlgorithm::HmacSha256, 32, 32, 16),
        (TsigAlgorithm::HmacSha256Trunc128, 32, 16, 16),
        (TsigAlgorithm::HmacSha384, 48, 48, 24),
        (TsigAlgorithm::HmacSha384Trunc192, 48, 24, 24),
        (TsigAlgorithm::HmacSha512, 64, 64, 32),
        (TsigAlgorithm::HmacSha512Trunc256, 64, 32, 32),
    ];
    for (algorithm, output, sent, fewest) in table {
        assert_eq!(algorithm.output_len(), output, "{}", algorithm.name());
        assert_eq!(algorithm.mac_len(), sent, "{}", algorithm.name());
        assert_eq!(algorithm.shortest_mac_len(), fewest, "{}", algorithm.name());
        let mut hmac = TsigHmac::keyed(algorithm, &[0x0b; 20]);
        hmac.update(b"Hi There");
        assert_eq!(hmac.finish().full().len(), output, "{}", algorithm.name());
    }
    assert_eq!(
        TsigAlgorithm::ALL,
        table.map(|(algorithm, ..)| algorithm),
        "ALL holds the nine algorithms of this build"
    );
}

/// A received MAC matches only at a size that the RFC allows and with every octet the same, and
/// a changed octet at any place fails.
/// Break: compare with `<=` where the floor is, or compare only the first octet.
#[test]
fn a_received_mac_matches_at_the_bounds_of_the_rfc_alone() {
    for algorithm in TsigAlgorithm::ALL {
        let mut hmac = TsigHmac::keyed(algorithm, &[0x0b; 20]);
        hmac.update(b"Hi There");
        let made = hmac.finish();
        let full = made.full().to_vec();
        let fewest = algorithm.shortest_mac_len();

        assert!(!made.matches(&[]), "{}: empty", algorithm.name());
        assert!(
            !made.matches(&full[..fewest - 1]),
            "{}: one below the fewest",
            algorithm.name()
        );
        assert!(
            made.matches(&full[..fewest]),
            "{}: the fewest",
            algorithm.name()
        );
        assert!(made.matches(&full), "{}: the output", algorithm.name());
        let mut longer = full.clone();
        longer.push(0);
        assert!(
            !made.matches(&longer),
            "{}: one past the output",
            algorithm.name()
        );

        for place in 0..full.len() {
            let mut changed = full.clone();
            changed[place] ^= 0x01;
            assert!(
                !made.matches(&changed),
                "{}: octet {place}",
                algorithm.name()
            );
        }
    }
}

/// A key keys the HMAC with its secret, a long one of RFC 4231 case 6 included, which HMAC hashes
/// first.
/// Break: key the HMAC with the name in place of the secret.
#[test]
fn a_key_keys_its_hmac_with_its_secret() {
    let key = TsigKey::new(
        &name("xfr.example.com"),
        TsigAlgorithm::HmacSha512,
        &[0xaa; 131],
    )
    .expect("a key");
    let mut hmac = key.hmac();
    hmac.update(b"Test Using Larger Than Block-Size Key - Hash Key First");
    let made = hmac.finish();
    assert_eq!(made.algorithm(), TsigAlgorithm::HmacSha512);
    assert_eq!(
        made.full(),
        hex(
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
             6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
        )
    );
}

/// Each name of the API and of the file reads in any case, and nothing else reads.
/// Break: compare the name with `==`.
#[test]
fn the_names_of_the_algorithms_read_in_any_case() {
    let names: [(&str, TsigAlgorithm); 9] = [
        ("hmac-sha1", TsigAlgorithm::HmacSha1),
        ("hmac-sha1-96", TsigAlgorithm::HmacSha1Trunc96),
        ("hmac-sha224", TsigAlgorithm::HmacSha224),
        ("hmac-sha256", TsigAlgorithm::HmacSha256),
        ("hmac-sha256-128", TsigAlgorithm::HmacSha256Trunc128),
        ("hmac-sha384", TsigAlgorithm::HmacSha384),
        ("hmac-sha384-192", TsigAlgorithm::HmacSha384Trunc192),
        ("hmac-sha512", TsigAlgorithm::HmacSha512),
        ("hmac-sha512-256", TsigAlgorithm::HmacSha512Trunc256),
    ];
    for (text, algorithm) in names {
        assert_eq!(algorithm.name(), text);
        assert_eq!(TsigAlgorithm::from_name(text), Some(algorithm), "{text}");
        assert_eq!(
            TsigAlgorithm::from_name(&text.to_ascii_uppercase()),
            Some(algorithm),
            "{text} in upper case"
        );
    }
    assert_eq!(
        TsigAlgorithm::from_name("Hmac-SHA256-128"),
        Some(TsigAlgorithm::HmacSha256Trunc128)
    );
    for refused in [
        "",
        "hmac-md5.sig-alg.reg.int",
        "HMAC-MD5.SIG-ALG.REG.INT",
        "gss-tsig",
        "hmac-sha256.",
        "hmac-sha256 ",
        "hmac-sha2",
        "hmac-sha256-12",
        "hamc-sha384",
    ] {
        assert_eq!(TsigAlgorithm::from_name(refused), None, "{refused:?}");
    }
}

/// Each key signs with the name of its hash, which it matches, and `hmac-sha1-96` is never the
/// name of a record.
/// Break: give `wire_name` the name of the API, `name`.
#[test]
fn each_algorithm_signs_with_the_name_of_its_hash() {
    let table: [(TsigAlgorithm, &str); 9] = [
        (TsigAlgorithm::HmacSha1, "hmac-sha1"),
        (TsigAlgorithm::HmacSha1Trunc96, "hmac-sha1"),
        (TsigAlgorithm::HmacSha224, "hmac-sha224"),
        (TsigAlgorithm::HmacSha256, "hmac-sha256"),
        (TsigAlgorithm::HmacSha256Trunc128, "hmac-sha256"),
        (TsigAlgorithm::HmacSha384, "hmac-sha384"),
        (TsigAlgorithm::HmacSha384Trunc192, "hmac-sha384"),
        (TsigAlgorithm::HmacSha512, "hmac-sha512"),
        (TsigAlgorithm::HmacSha512Trunc256, "hmac-sha512"),
    ];
    for (algorithm, wire) in table {
        assert_eq!(algorithm.wire_name(), wire, "{}", algorithm.name());
        assert!(
            algorithm.matches(&name(wire)),
            "{} matches {wire}",
            algorithm.name()
        );
        assert_ne!(algorithm.wire_name(), "hmac-sha1-96");
    }
}

/// An HMAC that `hmac` refused to key gives an empty MAC, which matches no received MAC of any
/// length, and gives no octet to send.
/// Break: give the unkeyed state a MAC of zeros of the full length.
#[test]
fn an_unkeyed_hmac_matches_nothing() {
    for algorithm in TsigAlgorithm::ALL {
        let mut hmac = TsigHmac::unkeyed(algorithm);
        hmac.update(b"Hi There");
        let made = hmac.finish();
        assert!(made.full().is_empty(), "{}", algorithm.name());
        assert!(made.for_wire().is_empty(), "{}", algorithm.name());
        for len in 0..=65 {
            for octet in [0x00, 0xff] {
                assert!(
                    !made.matches(&vec![octet; len]),
                    "{}: {len} octets of {octet:#04x}",
                    algorithm.name()
                );
            }
        }
    }
}

/// The algorithm name of a record matches in any case. A truncated form of RFC 8945 table 3
/// matches its own name and the name of its hash. A full form matches its hash alone, and
/// `hmac-sha1-96` is no name on the wire.
/// Break: match the truncated name for a full form too, or compare the octets with `==`.
#[test]
fn the_algorithm_name_of_a_record_matches_in_any_case() {
    let cases: [(TsigAlgorithm, &[&str], &[&str]); 9] = [
        (
            TsigAlgorithm::HmacSha1,
            &["hmac-sha1", "HMAC-SHA1"],
            &["hmac-sha1-96", "hmac-sha256"],
        ),
        (
            TsigAlgorithm::HmacSha1Trunc96,
            &["hmac-sha1", "Hmac-Sha1"],
            &["hmac-sha1-96", "HMAC-SHA1-96"],
        ),
        (
            TsigAlgorithm::HmacSha224,
            &["hmac-sha224", "HMAC-sha224"],
            &["hmac-sha256", "hmac-sha2"],
        ),
        (
            TsigAlgorithm::HmacSha256,
            &["hmac-sha256", "HMAC-SHA256"],
            &["hmac-sha256-128", "hmac-sha512"],
        ),
        (
            TsigAlgorithm::HmacSha256Trunc128,
            &["hmac-sha256", "hmac-sha256-128", "HMAC-SHA256-128"],
            &["hmac-sha384-192", "hmac-sha256-12"],
        ),
        (
            TsigAlgorithm::HmacSha384,
            &["hmac-sha384", "HMAC-SHA384"],
            &["hmac-sha384-192", "hamc-sha384"],
        ),
        (
            TsigAlgorithm::HmacSha384Trunc192,
            &["hmac-sha384", "hmac-sha384-192", "Hmac-Sha384-192"],
            &["hmac-sha256-128"],
        ),
        (
            TsigAlgorithm::HmacSha512,
            &["hmac-sha512", "HMAC-SHA512"],
            &["hmac-sha512-256"],
        ),
        (
            TsigAlgorithm::HmacSha512Trunc256,
            &["hmac-sha512", "hmac-sha512-256", "HMAC-SHA512-256"],
            &["hmac-sha384"],
        ),
    ];
    for (algorithm, taken, refused) in cases {
        for text in taken {
            assert!(
                algorithm.matches(&name(text)),
                "{} takes {text}",
                algorithm.name()
            );
        }
        for text in refused {
            assert!(
                !algorithm.matches(&name(text)),
                "{} refuses {text}",
                algorithm.name()
            );
        }
        // A name under it, or above it, is not it.
        let under = format!("{}.example", algorithm.name());
        assert!(!algorithm.matches(&name(&under)), "{under}");
        assert!(!algorithm.matches(&Name::root()), "the root");
    }
    assert!(
        !TsigAlgorithm::HmacSha256.matches(&name("hmac-md5.sig-alg.reg.int")),
        "no MD5"
    );
}

/// Each bound of a key, at the bound and one past it, beside the key that it takes.
/// Break: `>=` in place of `>` for the name, or `<=` in place of `<` for the secret.
#[test]
fn a_key_takes_its_bounds_and_refuses_one_past_each() {
    let algorithm = TsigAlgorithm::HmacSha256;
    let secret = [0x5a; 32];

    assert_eq!(
        TsigKey::new(&Name::root(), algorithm, &secret).map(|_| ()),
        Err(TsigKeyProblem::Root)
    );
    assert!(
        TsigKey::new(&name("a"), algorithm, &secret).is_ok(),
        "the shortest name"
    );

    let longest = name_of_octets(128);
    assert_eq!(
        TsigKey::new(&longest, algorithm, &secret)
            .expect("128 octets")
            .name()
            .wire_len(),
        128
    );
    assert_eq!(
        TsigKey::new(&name_of_octets(129), algorithm, &secret).map(|_| ()),
        Err(TsigKeyProblem::NameTooLong { octets: 129 })
    );
    assert_eq!(
        TsigKey::new(&name_of_octets(255), algorithm, &secret).map(|_| ()),
        Err(TsigKeyProblem::NameTooLong { octets: 255 })
    );

    let key = name("xfr.example.com");
    assert_eq!(
        TsigKey::new(&key, algorithm, &[]).map(|_| ()),
        Err(TsigKeyProblem::SecretTooShort { octets: 0 })
    );
    assert_eq!(
        TsigKey::new(&key, algorithm, &[0x5a; 15]).map(|_| ()),
        Err(TsigKeyProblem::SecretTooShort { octets: 15 })
    );
    assert!(
        TsigKey::new(&key, algorithm, &[0x5a; 16]).is_ok(),
        "16 octets"
    );
    assert!(
        TsigKey::new(&key, algorithm, &[0x5a; 512]).is_ok(),
        "512 octets"
    );
    assert_eq!(
        TsigKey::new(&key, algorithm, &[0x5a; 513]).map(|_| ()),
        Err(TsigKeyProblem::SecretTooLong { octets: 513 })
    );
}

/// The words of each refusal, which an operator reads.
#[test]
fn the_refusals_say_what_is_wrong_in_words() {
    assert_eq!(
        TsigKeyProblem::Root.to_string(),
        "a key name cannot be the root"
    );
    assert_eq!(
        TsigKeyProblem::NameTooLong { octets: 129 }.to_string(),
        "a key name takes at most 128 octets in wire format, and this one has 129"
    );
    assert_eq!(
        TsigKeyProblem::SecretTooShort { octets: 15 }.to_string(),
        "a secret takes at least 16 octets, and this one has 15"
    );
    assert_eq!(
        TsigKeyProblem::SecretTooLong { octets: 513 }.to_string(),
        "a secret takes at most 512 octets, and this one has 513"
    );
    assert_eq!(
        TsigNotAdded::Duplicate.to_string(),
        "a key of that name is in the set already, in some case"
    );
    assert_eq!(
        TsigNotAdded::TooMany.to_string(),
        "the set holds 256 keys, the most that it takes"
    );
}

/// A key name is kept in lower case, whatever case it came in.
/// Break: keep the name as it came.
#[test]
fn a_key_keeps_its_name_in_lower_case() {
    let key = TsigKey::new(
        &name("XFR.Example.COM"),
        TsigAlgorithm::HmacSha256,
        &[0x5a; 32],
    )
    .expect("a key");
    assert!(key.name().eq_exact(&name("xfr.example.com")));
    assert_eq!(key.name().to_string(), "xfr.example.com.");
    assert_eq!(key.algorithm(), TsigAlgorithm::HmacSha256);
}

/// Neither a key nor its HMAC prints an octet of the secret, in any form, and a MAC prints no
/// octet of itself: a MAC computed over a refused request would sign the message of a forger.
/// Break: derive `Debug` on `TsigKey`, or print the octets of `full` in the `Debug` of `TsigMac`.
#[test]
fn a_key_prints_no_octet_of_its_secret() {
    let secret = b"SECRETSECRETSECRET";
    let key =
        TsigKey::new(&name("xfr.example.com"), TsigAlgorithm::HmacSha256, secret).expect("a key");
    let mut hmac = key.hmac();
    hmac.update(b"a request that failed its check");
    let made = hmac.finish();
    let mac_hex: String = made
        .full()
        .iter()
        .map(|octet| format!("{octet:02x}"))
        .collect();
    let mac_printed = format!("{made:?} {made:#?}");
    assert!(mac_printed.contains("HmacSha256"), "{mac_printed}");
    assert!(mac_printed.contains("32"), "the length: {mac_printed}");
    for leak in [
        mac_hex.as_str(),
        &mac_hex[..8],
        &mac_hex[mac_hex.len() - 8..],
        format!("{:?}", &made.full()[..4]).trim_end_matches(']'),
    ] {
        assert!(!mac_printed.contains(leak), "{leak} in {mac_printed}");
    }

    let printed = format!("{key:?} {:?} {:#?}", key.hmac(), Some(&key));
    assert!(printed.contains("<redacted>"), "{printed}");
    assert!(printed.contains("xfr.example.com."), "{printed}");
    for leak in [
        "SECRET",
        "83, 69, 67",
        "534543",
        "U0VDUkVU",
        &format!("{:?}", &secret[..]),
    ] {
        assert!(!printed.contains(leak), "{leak} in {printed}");
    }
}

/// The set finds a key by its name in any case, refuses a second key of a name in another case,
/// and gives the key back to a removal in any case.
/// Break: look a name up as it came, with no fold, in `get` or in `remove`.
#[test]
fn the_set_finds_a_key_by_its_name_in_any_case() {
    let mut keys = TsigKeys::new();
    assert!(keys.is_empty());
    let key = TsigKey::new(
        &name("Xfr.Example.Com"),
        TsigAlgorithm::HmacSha384,
        &[0x5a; 48],
    )
    .expect("a key");
    keys.add(key).expect("room");

    for probe in ["xfr.example.com", "XFR.EXAMPLE.COM", "xFr.eXaMpLe.CoM"] {
        let found = keys.get(&name(probe)).expect(probe);
        assert_eq!(found.algorithm(), TsigAlgorithm::HmacSha384, "{probe}");
    }
    assert!(keys.get(&name("xfr.example.org")).is_none());
    assert!(keys.get(&name("example.com")).is_none());
    assert!(
        keys.get(&name_of_octets(255)).is_none(),
        "a name no key has"
    );

    let again = TsigKey::new(
        &name("XFR.EXAMPLE.COM"),
        TsigAlgorithm::HmacSha256,
        &[0x5b; 32],
    )
    .expect("a key");
    assert_eq!(keys.add(again), Err(TsigNotAdded::Duplicate));
    assert_eq!(keys.len(), 1);
    assert_eq!(
        keys.get(&name("xfr.example.com"))
            .map(|key| key.algorithm()),
        Some(TsigAlgorithm::HmacSha384),
        "the first key stays"
    );

    let removed = keys.remove(&name("XFR.example.COM")).expect("the key");
    assert!(removed.name().eq_exact(&name("xfr.example.com")));
    assert!(keys.is_empty());
    assert!(keys.remove(&name("xfr.example.com")).is_none());
}

/// A set takes 256 keys and refuses the 257th, and a removal makes room again.
/// Break: `>` in place of `>=` in `TsigKeys::add`.
#[test]
fn the_set_takes_256_keys_and_refuses_the_next() {
    let mut keys = TsigKeys::new();
    for index in 0..256 {
        let key = TsigKey::new(
            &name(&format!("key{index}.example")),
            TsigAlgorithm::HmacSha256,
            &[0x5a; 32],
        )
        .expect("a key");
        keys.add(key).expect("room");
    }
    assert_eq!(keys.len(), 256);
    assert_eq!(keys.iter().count(), 256);

    let next = || {
        TsigKey::new(
            &name("key256.example"),
            TsigAlgorithm::HmacSha256,
            &[0x5a; 32],
        )
        .expect("a key")
    };
    assert_eq!(keys.add(next()), Err(TsigNotAdded::TooMany));
    assert!(keys.get(&name("key256.example")).is_none());

    assert!(keys.remove(&name("key0.example")).is_some());
    assert_eq!(keys.add(next()), Ok(()));
    assert_eq!(keys.len(), 256);
}

/// Each fault of the key file has its word of the health, in a fixed order, and a
/// sentence of its own. Every word of a file and of a directory of `SecretFault` that the key file
/// can meet has its twin.
/// Break: give two faults one word, or spell `not_a_file` as `not_file`.
#[test]
fn each_fault_of_the_key_file_has_its_word_and_its_sentence() {
    let words: Vec<&str> = TsigFileFault::ALL
        .iter()
        .map(|fault| fault.word())
        .collect();
    assert_eq!(
        words,
        [
            "link",
            "not_a_file",
            "wrong_owner",
            "wrong_mode",
            "too_large",
            "unread",
            "not_toml",
            "version",
            "bad_entry",
            "duplicate",
            "too_many",
            "directory_link",
            "directory_not_a_directory",
            "directory_wrong_owner",
            "directory_wrong_mode",
            "directory_unread",
            "unsettled",
        ]
    );
    let sentences: std::collections::BTreeSet<String> = TsigFileFault::ALL
        .iter()
        .map(|fault| fault.to_string())
        .collect();
    assert_eq!(sentences.len(), TsigFileFault::ALL.len());
    for fault in TsigFileFault::ALL {
        let sentence = fault.to_string();
        assert!(
            !sentence.is_empty() && !sentence.ends_with('.'),
            "{sentence}"
        );
    }
    for twin in [
        crate::SecretFault::Link,
        crate::SecretFault::NotAFile,
        crate::SecretFault::WrongOwner,
        crate::SecretFault::WrongMode,
        crate::SecretFault::TooLarge,
        crate::SecretFault::Unread,
        crate::SecretFault::DirectoryLink,
        crate::SecretFault::DirectoryNotADirectory,
        crate::SecretFault::DirectoryWrongOwner,
        crate::SecretFault::DirectoryWrongMode,
        crate::SecretFault::DirectoryUnread,
        crate::SecretFault::Unsettled,
    ] {
        assert!(words.contains(&twin.word()), "{}", twin.word());
    }
}
