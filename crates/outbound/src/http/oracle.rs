//! The properties of [`read`] on any input. The unit tests, the replay of the regressions and the
//! fuzz target `proxy_head` hold the same ones, from this file (review OH-A-005).
//!
//! It compiles under `cfg(test)` and under `cfg(fuzzing)`, which cargo-fuzz sets, and the replay
//! of `tests/regressions.rs` includes it by its path. It names its items through `super`, so each
//! of the three gives it `read`, `Read`, `LONGEST` and `Problem`.

use super::{LONGEST, Problem, Read, read};

/// Every cut of an input of up to this many bytes is checked, and the last cut of a longer one,
/// so the fuzz target stays fast on an input of 8 KiB.
const EVERY_CUT: usize = 64;

/// `Ok` where [`read`] holds its properties on `input`, else what broke:
///
/// - A head that it reads ends with CR LF CR LF within the input and within [`LONGEST`] bytes. Its
///   status is final, not an interim 1xx, and the head alone reads the same.
/// - It asks for more only below [`LONGEST`] bytes, and refuses a head as too large only at that
///   length or past it.
/// - A refusal at a byte is what the bytes up to that byte give.
/// - Once it decides, more bytes change nothing: each cut checked is incomplete or reads the same.
pub fn holds(input: &[u8]) -> Result<(), String> {
    let found = read(input);
    match found {
        Ok(Read::Complete { length, status }) => {
            let head = input.get(..length).filter(|_| length <= LONGEST);
            if !head.is_some_and(|head| head.ends_with(b"\r\n\r\n")) {
                return Err(format!("the length {length} ends no head"));
            }
            let code = status.value();
            if (100..200).contains(&code) && code != 101 {
                return Err(format!("the final status {code} is interim"));
            }
            if head.map(read).as_ref() != Some(&found) {
                return Err("the head alone reads otherwise".to_owned());
            }
        }
        Ok(Read::Incomplete) if input.len() >= LONGEST => {
            return Err("incomplete at the bound".to_owned());
        }
        Ok(Read::Incomplete) => {}
        Err(Problem::HeadTooLarge) if input.len() < LONGEST => {
            return Err("too large below the bound".to_owned());
        }
        Err(Problem::HeadTooLarge) => {}
        Err(Problem::HeadUnreadable { at }) => {
            if input.get(..=at).map(read).as_ref() != Some(&found) {
                return Err(format!("a refusal at {at} that its own bytes do not give"));
            }
        }
        Err(other) => return Err(format!("a problem that the reader never gives: {other:?}")),
    }
    let last = input.len().saturating_sub(1);
    let cuts = (0..input.len().min(EVERY_CUT)).chain(std::iter::once(last));
    for cut in cuts.filter(|cut| *cut < input.len()) {
        let early = read(input.get(..cut).unwrap_or_default());
        if early != Ok(Read::Incomplete) && early != found {
            return Err(format!("the cut at {cut} bytes reads {early:?}"));
        }
    }
    Ok(())
}
