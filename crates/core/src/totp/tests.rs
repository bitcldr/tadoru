//! The codes against the vectors of the RFCs, the steps that a time allows, and the reader.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// The secret of RFC 4226 appendix D and, for SHA-1, of RFC 6238 appendix B.
fn rfc_seed() -> TotpSeed {
    TotpSeed::new(*b"12345678901234567890")
}

fn code(digits: &str) -> TotpCode {
    match LoginCode::parse(digits) {
        Some(LoginCode::Totp(code)) => code,
        other => panic!("{digits} was read as {other:?}"),
    }
}

fn step_of(digits: &str, now: i64) -> Option<u64> {
    rfc_seed()
        .step_of(&code(digits), UnixSeconds::new(now))
        .map(TotpStep::value)
}

/// RFC 4226 appendix D. Break: take the offset from another octet of the hash.
#[test]
fn the_codes_are_those_of_rfc_4226() {
    let codes = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (step, expected) in (0..).zip(codes) {
        let made = rfc_seed().code_at(TotpStep::new(step)).text();
        assert_eq!(made.expose(), expected, "step {step}");
    }
}

/// RFC 6238 appendix B for SHA-1, whose codes of 8 digits end in these six. One of them starts with
/// a zero, and one is past 32 bits of seconds. Break: write the code with no zeros in front.
#[test]
fn the_codes_are_those_of_rfc_6238() {
    for (now, step, expected) in [
        (59, 0x1, "287082"),
        (1_111_111_109, 0x023_523EC, "081804"),
        (1_111_111_111, 0x023_523ED, "050471"),
        (1_234_567_890, 0x273_EF07, "005924"),
        (2_000_000_000, 0x3F9_40AA, "279037"),
        (20_000_000_000, 0x27BC_86AA, "353130"),
    ] {
        let at = TotpStep::at(UnixSeconds::new(now)).unwrap();
        assert_eq!(at.value(), step, "second {now}");
        assert_eq!(rfc_seed().code_at(at).text().expose(), expected);
        assert_eq!(step_of(expected, now), Some(step));
    }
}

/// The counter takes all of its 64 bits. The values are of the HMAC of the standard library of
/// Python. Break: cut the counter to 32 bits.
#[test]
fn a_large_step_counts_in_full() {
    for (step, expected) in [(1 << 32, "999456"), (u64::MAX, "094451")] {
        let made = rfc_seed().code_at(TotpStep::new(step)).text();
        assert_eq!(made.expose(), expected, "step {step}");
    }
}

/// A step starts at a whole multiple of 30 seconds, and the last time of the type is in one.
#[test]
fn a_time_is_in_one_step() {
    let at = |now| TotpStep::at(UnixSeconds::new(now)).unwrap().value();
    assert_eq!([at(0), at(29), at(30), at(59), at(60)], [0, 0, 1, 1, 2]);
    assert_eq!(at(i64::MAX), 307_445_734_561_825_860);
}

/// One step back and one forward, and no more, from both ends of the step of now.
#[test]
fn a_time_allows_three_steps() {
    let allowed = |now| {
        let steps = TotpStep::allowed_at(UnixSeconds::new(now)).unwrap();
        steps.map(TotpStep::value)
    };
    assert_eq!(allowed(150), [4, 5, 6]);
    assert_eq!(allowed(179), [4, 5, 6]);
    assert_eq!(allowed(180), [5, 6, 7]);
    assert_eq!(allowed(0), [0, 0, 1]);
}

/// A time before 1970 has no step, and no code is good then, also not the one of step 0. The
/// control is second 0. Break: read a negative time as second 0.
#[test]
fn a_time_before_1970_has_no_step() {
    for now in [-1, -30, i64::MIN] {
        assert_eq!(TotpStep::at(UnixSeconds::new(now)), None, "second {now}");
        assert_eq!(TotpStep::allowed_at(UnixSeconds::new(now)), None);
        assert_eq!(step_of("755224", now), None, "second {now}");
    }
    assert_eq!(step_of("755224", 0), Some(0));
}

/// The code of step 5 is good from the start of step 4 to the end of step 6, and names step 5 the
/// whole time. Break: allow two steps, or leave one out.
#[test]
fn a_code_is_good_for_one_step_each_way() {
    assert_eq!(step_of("254676", 119), None);
    for now in 120..210 {
        assert_eq!(step_of("254676", now), Some(5), "second {now}");
    }
    assert_eq!(step_of("254676", 210), None);
    assert_eq!(step_of("254677", 150), None, "a wrong code");
}

/// Two allowed steps with one code: the answer is the newest, or the code is good once more.
///
/// The first pair are neighbors, and the second has a step between. A search with the HMAC of the
/// standard library of Python found both. Break: keep the first step that matches.
#[test]
fn a_code_of_two_steps_names_the_newest() {
    for (digits, older, newer) in [("911617", 910_737, 910_738), ("468457", 153_567, 153_569)] {
        for step in [older, newer] {
            let made = rfc_seed().code_at(TotpStep::new(step)).text();
            assert_eq!(made.expose(), digits, "step {step}");
        }
        let now = i64::try_from(older + 1).unwrap() * 30;
        assert_eq!(step_of(digits, now), Some(newer));
        // Two steps earlier, the newer one is not allowed yet.
        assert_eq!(step_of(digits, now - 60), Some(older));
    }
}

/// RFC 4648 section 10, with the padding taken off. Break: swap two letters of the alphabet.
#[test]
fn base32_is_that_of_rfc_4648() {
    for (octets, expected) in [
        ("", ""),
        ("f", "MY"),
        ("fo", "MZXQ"),
        ("foo", "MZXW6"),
        ("foob", "MZXW6YQ"),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI"),
    ] {
        assert_eq!(base32(octets.as_bytes()).expose(), expected, "{octets}");
    }
    assert_eq!(
        rfc_seed().base32().expose(),
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    );
}

/// Every character of the alphabet reads to its own five bits: the two codes hold all 32 of them,
/// in order. Break: read `2` as 25.
#[test]
fn a_recovery_code_reads_to_its_octets() {
    for (text, octets) in [
        (
            "abcd-efgh-ijkl-mnop",
            [0x00, 0x44, 0x32, 0x14, 0xc7, 0x42, 0x54, 0xb6, 0x35, 0xcf],
        ),
        (
            "qrst-uvwx-yz23-4567",
            [0x84, 0x65, 0x3a, 0x56, 0xd7, 0xc6, 0x75, 0xbe, 0x77, 0xdf],
        ),
    ] {
        let Some(LoginCode::Recovery(read)) = LoginCode::parse(text) else {
            panic!("{text} was not read as a recovery code");
        };
        assert_eq!(*read.0, octets, "{text}");
        assert_eq!(RecoveryCode::new(octets).text().expose(), text);
    }
}

/// Each way to write a code gives the one text that the server hashes. The control is a text with
/// one character less.
#[test]
fn each_spelling_of_a_code_reads_the_same() {
    let read = |text: &str| match LoginCode::parse(text) {
        Some(LoginCode::Totp(code)) => Some(code.text().expose().to_owned()),
        Some(LoginCode::Recovery(code)) => Some(code.text().expose().to_owned()),
        None => None,
    };
    for text in ["005924", "005 924", " 005924\r\n", "005-924", "0 0 5 9 2 4"] {
        assert_eq!(read(text).as_deref(), Some("005924"), "{text:?}");
    }
    for text in [
        "k7qd-2m4x-abcd-efgh",
        "K7QD-2M4X-ABCD-EFGH",
        "k7qd2m4xabcdefgh",
        "K7qd 2m4x\tabcd efgh\n",
        "--k7qd-2m4x-abcd-efgh--",
    ] {
        assert_eq!(read(text).as_deref(), Some("k7qd-2m4x-abcd-efgh"));
    }
    for text in ["00592", "k7qd-2m4x-abcd-efg"] {
        assert_eq!(read(text), None, "{text:?}");
    }
}

#[test]
fn a_text_that_is_no_code_is_refused() {
    for text in [
        "",
        " - ",
        "0059245",
        "00592a",
        "+05924",
        // Six digits of another script, and digits in full width.
        "\u{660}\u{661}\u{662}\u{663}\u{664}\u{665}",
        "\u{ff10}\u{ff10}\u{ff15}\u{ff19}\u{ff12}\u{ff14}",
        // A space that is not of ASCII.
        "005\u{a0}924",
        // Each character that base32 leaves out, and its padding.
        "07qd-2m4x-abcd-efgh",
        "17qd-2m4x-abcd-efgh",
        "87qd-2m4x-abcd-efgh",
        "97qd-2m4x-abcd-efgh",
        "k7qd-2m4x-abcd-efg=",
        "k7qd-2m4x-abcd-efghi",
        // The Kelvin sign, whose lower case is `k`.
        "\u{212a}7qd-2m4x-abcd-efgh",
    ] {
        assert!(LoginCode::parse(text).is_none(), "{text:?} was read");
    }
}

/// The bound holds for the text as it came, with its spaces. Break: count after they are out.
#[test]
fn a_long_text_is_refused_whole() {
    assert!(LoginCode::parse(&format!("{}005924", " ".repeat(58))).is_some());
    assert!(LoginCode::parse(&format!("{}005924", " ".repeat(59))).is_none());
}

/// The link has the name of the account, the seed and the issuer, and nothing else. A name of a new account needs no
/// escape, and one with a sign of a link in it opens no second part.
/// Break: leave the escape out.
#[test]
fn the_link_names_the_account_and_the_seed() {
    let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let link = |name: &str| rfc_seed().link(name).expose().to_owned();
    let taken: String = ('!'..='~')
        .filter(|sign| crate::account::check_name(&sign.to_string()).is_ok())
        .collect();
    assert_eq!(taken, "-.0123456789_abcdefghijklmnopqrstuvwxyz");
    for name in ["alice", taken.as_str()] {
        assert_eq!(
            link(name),
            format!("otpauth://totp/Tadoru:{name}?secret={seed}&issuer=Tadoru")
        );
    }
    assert_eq!(
        link("a b?secret=x&é/%"),
        format!(
            "otpauth://totp/Tadoru:a%20b%3Fsecret%3Dx%26%C3%A9%2F%25?secret={seed}&issuer=Tadoru"
        )
    );
}

/// Break: derive `Debug` for one of them.
#[test]
fn no_debug_text_holds_a_secret() {
    let seed = rfc_seed();
    assert_eq!(format!("{seed:?}"), REDACTED);
    assert_eq!(
        format!("{:?}", LoginCode::parse("005924")),
        "Some(Totp(<redacted>))"
    );
    assert_eq!(
        format!("{:?}", LoginCode::parse("k7qd-2m4x-abcd-efgh")),
        "Some(Recovery(<redacted>))"
    );
}
