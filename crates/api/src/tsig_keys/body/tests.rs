//! The fixed reader of the body of a creation: each member, each escape and each refusal, and
//! generated bodies held to `serde_json`.

use super::*;

/// Each member reads, in any order, with whitespace around each token.
#[test]
fn each_member_reads_in_any_order() {
    let read = read(
        b" \t\n{ \"secret_text\" : \"a phrase\" ,\r\n\"algorithm\":\"hmac-sha1\", \"name\":\"k.example\" } \n",
    )
    .unwrap();
    assert_eq!(read.name.as_str(), "k.example");
    assert_eq!(
        read.algorithm.as_deref().map(String::as_str),
        Some("hmac-sha1")
    );
    assert_eq!(
        read.secret_text.as_deref().map(String::as_str),
        Some("a phrase")
    );
    assert!(read.secret_base64.is_none());
    let both = read_both(br#"{"name":"k","secret_base64":"QUJD","secret_text":"x"}"#);
    assert_eq!(
        both.secret_base64.as_deref().map(String::as_str),
        Some("QUJD")
    );
    assert_eq!(both.secret_text.as_deref().map(String::as_str), Some("x"));
}

fn read_both(body: &[u8]) -> Body {
    read(body).unwrap()
}

/// Every escape of RFC 8259 section 7, a surrogate pair, and an escaped key. Break: decode a
/// surrogate pair as two characters, or drop the arm of `\/`.
#[test]
fn every_escape_decodes() {
    let read = read_raw(r#"{"name":"a\"b\\c\/d\be\ff\ng\rh\ti\u00e9\u20AC\ud83d\ude00"}"#);
    assert_eq!(
        read.name.as_str(),
        "a\"b\\c/d\u{8}e\u{c}f\ng\rh\ti\u{e9}\u{20ac}\u{1f600}"
    );
    // Raw UTF-8 goes through as it is.
    let read = read_raw("{\"name\":\"\u{e9}\u{1f600}\"}");
    assert_eq!(read.name.as_str(), "\u{e9}\u{1f600}");
}

fn read_raw(body: &str) -> Body {
    read(body.as_bytes()).unwrap()
}

/// Each body that does not read is the one refusal: not an object, a member that the route does
/// not take, a member twice, a value that is not a string, no name, text after the object, a bad
/// escape, a lone surrogate, a control character, text that is not UTF-8, a key past its room, and
/// a body cut anywhere. Break: take a second `name`, or a number.
#[test]
fn each_body_that_does_not_read_is_refused() {
    let refused: &[&[u8]] = &[
        b"",
        b" ",
        b"[]",
        b"\"name\"",
        b"null",
        b"{",
        b"{}",
        br#"{"name":"k","other":"x"}"#,
        br#"{"name":"k","name":"l"}"#,
        br#"{"name":"k","secret_text":"a","secret_text":"b"}"#,
        br#"{"name":1}"#,
        br#"{"name":null}"#,
        br#"{"name":["k"]}"#,
        br#"{"name":{"k":"l"}}"#,
        br#"{"name":true}"#,
        br#"{"algorithm":"hmac-sha256"}"#,
        br#"{"name":"k"} x"#,
        br#"{"name":"k"}{}"#,
        br#"{"name":"k",}"#,
        br#"{,"name":"k"}"#,
        br#"{"name" "k"}"#,
        br#"{"name":"k" "algorithm":"x"}"#,
        br#"{'name':'k'}"#,
        br#"{name:"k"}"#,
        br#"{"name":"a\x"}"#,
        br#"{"name":"a\u00g0"}"#,
        br#"{"name":"a\u00"}"#,
        br#"{"name":"a\ud83d"}"#,
        br#"{"name":"a\ud83dx"}"#,
        br#"{"name":"a\ud83dA"}"#,
        br#"{"name":"a\ude00"}"#,
        b"{\"name\":\"a\x01b\"}",
        b"{\"name\":\"a\nb\"}",
        b"{\"name\":\"\xff\"}",
        b"{\"na\xffme\":\"k\"}",
        br#"{"secret_base64_more":"k","name":"k"}"#,
        br#"{"secret_base64x":"k","name":"k"}"#,
        b"\xef\xbb\xbf{\"name\":\"k\"}",
    ];
    for body in refused {
        assert_eq!(
            read(body).map(|_| ()),
            Err(Unreadable),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    let whole = br#"{"name":"k.example","secret_text":"a long phrase of the peer"}"#;
    assert!(read(whole).is_ok());
    for cut in 0..whole.len() {
        assert_eq!(
            read(&whole[..cut]).map(|_| ()),
            Err(Unreadable),
            "cut at {cut}"
        );
    }
}

/// A failure after the secret was read drops it with the rest: the refusal is the unit type, so
/// nothing of the secret can ride in it. Break: return the members read so far.
#[test]
fn a_failure_after_the_secret_drops_it() {
    for body in [
        &br#"{"secret_text":"MARKER-secret-of-the-peer","name":"k","name":"l"}"#[..],
        br#"{"secret_base64":"TUFSS0VSLXNlY3JldA==","other":"x"}"#,
        br#"{"secret_text":"MARKER-secret-of-the-peer"} tail"#,
        br#"{"secret_text":"MARKER-secret-of-the-peer"}"#,
    ] {
        let refused = read(body).map(|_| ()).unwrap_err();
        assert_eq!(format!("{refused:?}"), "Unreadable");
    }
}

/// The `Debug` of a body that reads names the name and the algorithm, and only the lengths of the
/// secrets. Break: derive `Debug`.
#[test]
fn the_debug_of_a_body_holds_no_secret() {
    let read =
        read(br#"{"name":"k","secret_base64":"TUFSS0VS","secret_text":"MARKER-text"}"#).unwrap();
    let printed = format!("{read:?}");
    assert!(printed.contains("\"k\""), "{printed}");
    assert!(!printed.contains("TUFSS0VS"), "{printed}");
    assert!(!printed.contains("MARKER"), "{printed}");
}

/// A decoded string never needs more room than its raw text, so the longest escapes of a whole
/// body of 4 KiB read. Break: reserve half the raw length.
#[test]
fn the_longest_escapes_fit_their_room() {
    let mut body = String::from(r#"{"name":"k","secret_text":""#);
    while body.len() + 14 < crate::guard::KEY_BODY {
        body.push_str(r"\ud83d\ude00");
    }
    body.push_str("\"}");
    let read = read(body.as_bytes()).unwrap();
    let text = read.secret_text.unwrap();
    assert!(text.chars().all(|character| character == '\u{1f600}'));
    let mut body = String::from(r#"{"name":"k","secret_text":""#);
    while body.len() + 4 < crate::guard::KEY_BODY {
        body.push_str(r"\n");
    }
    body.push_str("\"}");
    assert!(read_raw(&body).secret_text.is_some());
}

/// A small generator, so the generated tests run the same on every machine.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next()).unwrap() % bound
    }
}

/// A string of any characters, written with any escape.
fn any_text(seeded: &mut Seeded) -> (String, String) {
    let mut text = String::new();
    let mut raw = String::new();
    for _ in 0..seeded.below(24) {
        let character = match seeded.below(6) {
            0 => char::from(u8::try_from(seeded.below(0x20)).unwrap()),
            1 => ['"', '\\', '/'][seeded.below(3)],
            2 => '\u{1f600}',
            3 => '\u{e9}',
            _ => char::from(u8::try_from(0x20 + seeded.below(0x5f)).unwrap()),
        };
        text.push(character);
        let point = u32::from(character);
        match (character, seeded.below(3)) {
            ('"', _) => raw.push_str("\\\""),
            ('\\', _) => raw.push_str("\\\\"),
            (_, 0) if point > 0xFFFF => {
                let low = point - 0x1_0000;
                raw.push_str(&format!(
                    "\\u{:04x}\\u{:04X}",
                    0xD800 + (low >> 10),
                    0xDC00 + (low & 0x3FF)
                ));
            }
            (_, 0) => raw.push_str(&format!("\\u{point:04x}")),
            _ if point < 0x20 => raw.push_str(&format!("\\u{point:04X}")),
            _ => raw.push(character),
        }
    }
    (text, raw)
}

/// Generated bodies of the four members in any order, with any escapes, and generated changes of
/// them: where this reader reads a body, `serde_json` reads it to the same strings, and a body
/// that `serde_json` reads to a valid shape reads here too. Break: refuse `\/`, or take a
/// control character raw.
#[test]
fn generated_bodies_read_as_serde_json_reads_them() {
    let names = ["name", "algorithm", "secret_base64", "secret_text"];
    let mut seeded = Seeded(0x7518_0008);
    for round in 0..512 {
        let mut members: Vec<(&str, String, String)> = Vec::new();
        let mut order: Vec<&str> = names.to_vec();
        for index in (1..order.len()).rev() {
            order.swap(index, seeded.below(index + 1));
        }
        for name in order {
            if name == "name" || seeded.below(2) == 0 {
                let (text, raw) = any_text(&mut seeded);
                members.push((name, text, raw));
            }
        }
        let mut body = String::from("{");
        for (index, (name, _, raw)) in members.iter().enumerate() {
            if index > 0 {
                body.push(',');
            }
            body.push_str(&format!(" \"{name}\" :\t\"{raw}\""));
        }
        body.push('}');
        let mut bytes = body.into_bytes();
        let read = read(&bytes)
            .unwrap_or_else(|_| panic!("round {round}: {}", String::from_utf8_lossy(&bytes)));
        for (name, text, _) in &members {
            let got = match *name {
                "name" => Some(&read.name),
                "algorithm" => read.algorithm.as_ref(),
                "secret_base64" => read.secret_base64.as_ref(),
                _ => read.secret_text.as_ref(),
            };
            assert_eq!(
                got.map(|got| got.as_str()),
                Some(text.as_str()),
                "round {round}"
            );
        }
        agrees(&bytes);
        // One changed byte: both readers agree whether it reads, and on what.
        if !bytes.is_empty() {
            let at = seeded.below(bytes.len());
            bytes[at] = u8::try_from(seeded.below(256)).unwrap();
            agrees(&bytes);
        }
    }
}

/// Whether `serde_json` reads `body` as an object of string members of the four names, each once,
/// with `name`: the shape this reader takes, and the strings it reads.
fn by_serde(body: &[u8]) -> Option<Vec<(String, String)>> {
    struct Pairs(Vec<(String, serde_json::Value)>);
    impl<'de> serde::Deserialize<'de> for Pairs {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Visit;
            impl<'de> serde::de::Visitor<'de> for Visit {
                type Value = Pairs;
                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("an object")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Pairs, A::Error> {
                    let mut pairs = Vec::new();
                    while let Some(pair) = map.next_entry()? {
                        pairs.push(pair);
                    }
                    Ok(Pairs(pairs))
                }
            }
            deserializer.deserialize_map(Visit)
        }
    }
    let Pairs(pairs) = serde_json::from_slice(body).ok()?;
    let mut seen = Vec::new();
    for (key, value) in pairs {
        if !["name", "algorithm", "secret_base64", "secret_text"].contains(&key.as_str())
            || seen.iter().any(|(seen, _): &(String, String)| *seen == key)
        {
            return None;
        }
        seen.push((key, value.as_str()?.to_owned()));
    }
    seen.iter().any(|(key, _)| key == "name").then_some(seen)
}

fn agrees(body: &[u8]) {
    let ours = read(body).ok();
    let theirs = by_serde(body);
    assert_eq!(
        ours.is_some(),
        theirs.is_some(),
        "{}",
        String::from_utf8_lossy(body)
    );
    if let (Some(ours), Some(theirs)) = (ours, theirs) {
        for (key, value) in theirs {
            let got = match key.as_str() {
                "name" => Some(&ours.name),
                "algorithm" => ours.algorithm.as_ref(),
                "secret_base64" => ours.secret_base64.as_ref(),
                _ => ours.secret_text.as_ref(),
            };
            assert_eq!(got.map(|got| got.as_str()), Some(value.as_str()));
        }
    }
}

/// Any bytes never panic, and a body that reads holds a name. Break: index past the end at a cut
/// escape.
#[test]
fn any_bytes_never_panic() {
    let mut seeded = Seeded(0x7518_0009);
    let alphabet = b"{}[]\":,\\u0aDd8eE \t\n\rname";
    for _ in 0..4096 {
        let length = seeded.below(48);
        let body: Vec<u8> = (0..length)
            .map(|_| match seeded.below(4) {
                0 => u8::try_from(seeded.below(256)).unwrap(),
                _ => alphabet[seeded.below(alphabet.len())],
            })
            .collect();
        agrees(&body);
    }
}
