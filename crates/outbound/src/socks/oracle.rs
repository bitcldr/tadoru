//! The oracle of the reader of replies (`08-outbound-proxy.md`, "The oracle of the tests").
//!
//! For any input, [`read`] returns a reply with the length that it took, a refusal, or the count
//! of bytes that it needs. [`check`] (in `properties.rs`, which the fuzz target `proxy_reply` holds
//! too) tests each property of that contract on its own and returns every property that a reader
//! breaks. The generators below write the replies of the property tests. Each mutant breaks the
//! real reader in a known way, and its test asserts that its named property catches it, so no
//! property can pass in silence (review OB-P-001).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::properties::{Broken, check, reply_of};
use super::*;

type Outcome = Result<Read, Problem>;

/// A generator of the property tests, xorshift, so each seed gives one run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        (self.next() >> 11) % bound
    }

    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        (0..count).map(|_| self.byte()).collect()
    }
}

const REPLIES: [Reply; 4] = [
    Reply::Method(Method::NoAuthentication),
    Reply::Method(Method::UsernamePassword),
    Reply::Login,
    Reply::Connect,
];

/// A reply that the proxy can send and the reader takes, written by the layout of RFC 1928 and
/// RFC 1929. Its length is the length of the vector.
fn frame(draws: &mut Draws, reply: Reply) -> Vec<u8> {
    match reply {
        Reply::Method(Method::NoAuthentication) => vec![0x05, 0x00],
        Reply::Method(Method::UsernamePassword) => vec![0x05, 0x02],
        Reply::Login => vec![0x01, 0x00],
        Reply::Connect => {
            let mut out = vec![0x05, 0x00, 0x00];
            match draws.below(3) {
                0 => {
                    out.push(0x01);
                    out.extend(draws.bytes(4));
                }
                1 => {
                    out.push(0x04);
                    out.extend(draws.bytes(16));
                }
                _ => {
                    let size = 1 + draws.below(255) as u8;
                    out.extend([0x03, size]);
                    out.extend(draws.bytes(usize::from(size)));
                }
            }
            out.extend(draws.bytes(2));
            out
        }
    }
}

fn assert_holds(reply: Reply, input: &[u8], frame: Option<usize>) {
    let broken = check(|bytes| read(bytes, reply), input, frame);
    assert!(broken.is_empty(), "{reply:?} {input:02x?}: {broken:?}");
}

#[test]
fn every_input_of_up_to_two_bytes_holds_the_oracle() {
    for reply in REPLIES {
        assert_holds(reply, &[], None);
        for first in 0..=255u8 {
            assert_holds(reply, &[first], None);
            for second in 0..=255u8 {
                assert_holds(reply, &[first, second], None);
            }
        }
    }
}

#[test]
fn every_head_of_a_connect_reply_holds_the_oracle() {
    let mut draws = Draws(0x5eed_50c5);
    for version in [4u8, 5, 6] {
        for code in [0u8, 1, 255] {
            for reserved in [0u8, 1] {
                for atyp in 0..=255u8 {
                    for size in [0u8, 1, 9, 255] {
                        let mut input = vec![version, code, reserved, atyp, size];
                        let tail = draws.below(270) as usize;
                        input.extend(draws.bytes(tail));
                        assert_holds(Reply::Connect, &input, None);
                    }
                }
            }
        }
    }
}

#[test]
fn random_inputs_hold_the_oracle() {
    let mut draws = Draws(0x0b5e_55ed);
    for reply in REPLIES {
        for _ in 0..20_000 {
            let mut input = match draws.below(2) {
                0 => frame(&mut draws, reply),
                _ => Vec::new(),
            };
            if !input.is_empty() && draws.below(2) == 0 {
                let at = draws.below(input.len() as u64) as usize;
                input[at] = draws.byte();
            }
            let tail = draws.below(300) as usize;
            input.extend(draws.bytes(tail));
            input.truncate(draws.below(301) as usize);
            assert_holds(reply, &input, None);
        }
    }
}

#[test]
fn a_reply_followed_by_more_bytes_takes_only_its_own_length() {
    let mut draws = Draws(0x7a11_0f5e);
    for reply in REPLIES {
        for _ in 0..5_000 {
            let mut input = frame(&mut draws, reply);
            let length = input.len();
            let tail = draws.below(40) as usize;
            input.extend(draws.bytes(tail));
            assert_holds(reply, &input, Some(length));
        }
    }
    // Each domain length, so each total from 8 to 262 is a frame once.
    for size in 1..=255u8 {
        let mut input = vec![0x05, 0x00, 0x00, 0x03, size];
        input.extend(vec![b'n'; usize::from(size)]);
        input.extend([0x00, 0x35]);
        let length = input.len();
        input.extend(b"tunnel");
        assert_holds(Reply::Connect, &input, Some(length));
    }
}

/// The input of the mutant tests: a reply of `CONNECT` to an IPv4 address, then tunnel bytes.
fn mutant_input() -> (Vec<u8>, usize) {
    let mut input = vec![0x05, 0x00, 0x00, 0x01, 192, 0, 2, 7, 0x04, 0x38];
    let length = input.len();
    input.extend(b"tunnel");
    (input, length)
}

/// Run a mutant of the real reader on [`mutant_input`], after the control: the real reader breaks
/// no property there.
fn broken_by(mutant: impl Fn(&[u8]) -> Outcome) -> Vec<Broken> {
    let (input, length) = mutant_input();
    broken_on(&input, Some(length), mutant)
}

/// Run a mutant of the real reader on `input`, after the control: the real reader breaks no
/// property there.
fn broken_on(input: &[u8], frame: Option<usize>, mutant: impl Fn(&[u8]) -> Outcome) -> Vec<Broken> {
    let real = check(|bytes| read(bytes, Reply::Connect), input, frame);
    assert_eq!(real, []);
    check(mutant, input, frame)
}

#[test]
fn a_panic_breaks_the_property_panicked() {
    let broken = broken_by(|bytes| {
        assert_ne!(bytes.len(), 3, "the mutant panics");
        read(bytes, Reply::Connect)
    });
    assert!(broken.contains(&Broken::Panicked), "{broken:?}");
}

#[test]
fn an_answer_that_depends_on_the_cut_breaks_the_property_split() {
    let broken = broken_by(|bytes| match bytes.len() {
        1 => Err(Problem::EmptyDomain),
        _ => read(bytes, Reply::Connect),
    });
    assert!(broken.contains(&Broken::Split), "{broken:?}");
}

#[test]
fn an_ask_past_the_reply_breaks_the_property_overread() {
    let broken = broken_by(|bytes| match read(bytes, Reply::Connect) {
        Ok(Read::Incomplete { more }) => Ok(Read::Incomplete { more: more + 1 }),
        other => other,
    });
    assert!(broken.contains(&Broken::Overread), "{broken:?}");
}

#[test]
fn a_length_short_of_the_reply_breaks_the_property_length() {
    let broken = broken_by(|bytes| match read(bytes, Reply::Connect) {
        Ok(Read::Complete { length }) if length > 1 => Ok(Read::Complete { length: length - 1 }),
        other => other,
    });
    assert!(broken.contains(&Broken::Length), "{broken:?}");
}

#[test]
fn a_reader_that_takes_the_tunnel_bytes_breaks_the_property_greedy() {
    let broken = broken_by(|bytes| match read(bytes, Reply::Connect) {
        Ok(Read::Complete { .. }) => Ok(Read::Complete {
            length: bytes.len(),
        }),
        other => other,
    });
    assert!(broken.contains(&Broken::Greedy), "{broken:?}");
}

/// A reply cut after one byte, where the real reader asks for 1 more.
const CUT: [u8; 1] = [0x05];

/// The reply of [`mutant_input`] alone, with no byte after it.
const FITTING: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 192, 0, 2, 7, 0x04, 0x38];

#[test]
fn an_ask_that_the_whole_input_does_not_repeat_breaks_the_property_split() {
    // Fed in the counts that it asks for, the reader asks for 5 at the start, so fed whole it must
    // ask for the 4 that the cut input lacks. It asks for 5 there too (review OB-A-003).
    let broken = broken_on(&CUT, None, |bytes| match read(bytes, Reply::Connect) {
        Ok(Read::Incomplete { .. }) => Ok(Read::Incomplete { more: 5 }),
        other => other,
    });
    assert_eq!(broken, [Broken::Split]);
}

#[test]
fn an_ask_for_no_byte_breaks_the_property_overread() {
    let broken = broken_on(&CUT, None, |bytes| match read(bytes, Reply::Connect) {
        Ok(Read::Incomplete { .. }) => Ok(Read::Incomplete { more: 0 }),
        other => other,
    });
    assert!(broken.contains(&Broken::Overread), "{broken:?}");
}

#[test]
fn a_length_of_0_or_past_the_input_breaks_the_property_length() {
    // A reply of length 0 on every input, the empty one too, so its prefix of length 0 agrees.
    let empty = broken_on(&FITTING, None, |_| Ok(Read::Complete { length: 0 }));
    assert!(empty.contains(&Broken::Length), "{empty:?}");
    let past = broken_on(&FITTING, None, |bytes| match read(bytes, Reply::Connect) {
        Ok(Read::Complete { .. }) => Ok(Read::Complete {
            length: bytes.len() + 1,
        }),
        other => other,
    });
    assert!(past.contains(&Broken::Length), "{past:?}");
}

/// Four choices name four replies.
#[test]
fn the_four_choices_of_the_fuzz_target_give_four_replies() {
    let replies: Vec<Reply> = (0..4).map(reply_of).collect();
    for (at, reply) in replies.iter().enumerate() {
        assert!(!replies[..at].contains(reply), "{reply:?} repeats");
    }
    assert_eq!(reply_of(4), replies[0]);
}
