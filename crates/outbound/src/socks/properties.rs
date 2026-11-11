//! The properties of [`read`] on any input: the oracle of `08-outbound-proxy.md`, "The oracle of
//! the tests". The unit tests of `oracle.rs`, the replay of the regressions and the fuzz target
//! `proxy_reply` hold the same ones, from this file.
//!
//! It compiles under `cfg(test)` and under `cfg(fuzzing)`, which cargo-fuzz sets, and the replay
//! of `tests/regressions.rs` includes it by its path. It names its items through `super`, so each
//! of the three gives it `read`, `Read`, `Reply`, `Method` and `Problem`.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::{LONGEST, Method, Problem, Read, Reply, read};

type Outcome = Result<Read, Problem>;

/// The longest input that [`holds`] checks. The longest reply is 262 bytes, so this holds one
/// reply and tunnel bytes after it, and the checks stay fast on a long input.
const LONGEST_CHECKED: usize = 300;
const _: () = assert!(LONGEST_CHECKED > LONGEST);

/// The reply that the choice byte of the fuzz target names: four choices, four replies.
pub fn reply_of(choice: u8) -> Reply {
    match choice % 4 {
        0 => Reply::Method(Method::NoAuthentication),
        1 => Reply::Method(Method::UsernamePassword),
        2 => Reply::Login,
        _ => Reply::Connect,
    }
}

/// `Ok` where [`read`] holds every property of [`check`] on the input, else the properties that
/// it breaks. The first byte of `data` chooses the reply to read, and the rest is the input.
pub fn holds(data: &[u8]) -> Result<(), String> {
    let Some((&choice, rest)) = data.split_first() else {
        return Ok(());
    };
    let reply = reply_of(choice);
    let input = rest.get(..LONGEST_CHECKED).unwrap_or(rest);
    let broken = check(|bytes| read(bytes, reply), input, None);
    if broken.is_empty() {
        Ok(())
    } else {
        Err(format!("{reply:?} {input:02x?}: {broken:?}"))
    }
}

/// A property of the oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Broken {
    /// The reader panicked on a prefix of the input.
    Panicked,
    /// Fed one byte at a time, or in the counts that it asks for, the reader ends elsewhere than
    /// fed whole.
    Split,
    /// The reader asked for no byte, or for a byte past the end of the reply.
    Overread,
    /// The length that the reader took is not the length of a reply that it reads.
    Length,
    /// After a reply of a length that the generator wrote, the reader took another length.
    Greedy,
}

/// Every property that `reader` breaks on `input`. `frame` is the length of the reply at the start
/// of `input`, as the generator wrote it, where it wrote one.
pub fn check(reader: impl Fn(&[u8]) -> Outcome, input: &[u8], frame: Option<usize>) -> Vec<Broken> {
    // A panic is an answer of its own, `None`, so each property still runs.
    let answer = |bytes: &[u8]| catch_unwind(AssertUnwindSafe(|| reader(bytes))).ok();
    let whole = answer(input);
    let mut broken = Vec::new();

    if (0..=input.len()).any(|end| answer(&input[..end]).is_none()) {
        broken.push(Broken::Panicked);
    }

    if one_at_a_time(&answer, input) != whole || !asked_counts_agree(&answer, input, &whole) {
        broken.push(Broken::Split);
    }

    let end = frame.or(match whole {
        Some(Ok(Read::Complete { length })) => Some(length),
        _ => None,
    });
    let overread = (0..=input.len()).any(|taken| match answer(&input[..taken]) {
        Some(Ok(Read::Incomplete { more })) => {
            more == 0 || end.is_some_and(|end| taken + more > end)
        }
        _ => false,
    });
    if overread {
        broken.push(Broken::Overread);
    }

    if let Some(Ok(Read::Complete { length })) = whole
        && (length == 0 || length > input.len() || answer(&input[..length]) != whole)
    {
        broken.push(Broken::Length);
    }

    if let Some(frame) = frame
        && whole != Some(Ok(Read::Complete { length: frame }))
    {
        broken.push(Broken::Greedy);
    }
    broken
}

/// The answer on the first prefix, one byte longer each time, that is not `Incomplete`, or on
/// the whole input.
fn one_at_a_time(answer: &impl Fn(&[u8]) -> Option<Outcome>, input: &[u8]) -> Option<Outcome> {
    for end in 0..input.len() {
        let seen = answer(&input[..end]);
        if !matches!(seen, Some(Ok(Read::Incomplete { .. }))) {
            return seen;
        }
    }
    answer(input)
}

/// Feed the input the way a caller does, in the counts that the reader asks for. Where the input
/// runs out inside a count, the reader fed whole holds a part of that count. It cannot complete
/// there, and where it still asks, it asks for the rest of that count. It can refuse on the part,
/// which [`one_at_a_time`] holds to the answer fed whole.
fn asked_counts_agree(
    answer: &impl Fn(&[u8]) -> Option<Outcome>,
    input: &[u8],
    whole: &Option<Outcome>,
) -> bool {
    let mut taken = 0;
    loop {
        let seen = answer(&input[..taken]);
        match seen {
            Some(Ok(Read::Incomplete { more })) if more > 0 && taken + more <= input.len() => {
                taken += more;
            }
            Some(Ok(Read::Incomplete { more })) if more > 0 => {
                let rest = taken + more - input.len();
                return match whole {
                    Some(Ok(Read::Incomplete { more })) => *more == rest,
                    Some(Ok(Read::Complete { .. })) => false,
                    Some(Err(_)) | None => true,
                };
            }
            other => return other == *whole,
        }
    }
}
