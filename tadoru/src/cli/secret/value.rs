//! The reader of the value of `tadoru secret set`: straight from the descriptor into one buffer of
//! a fixed size, wiped at its drop, with no buffered reader and no copy.

use std::os::fd::BorrowedFd;

use rustix::io::Errno;
use tadoru_core::{BadValue, NodeSecret, Secret, ServerSecret};
use zeroize::Zeroizing;

use super::Stop;
use super::terminal::{CANCELLED, terminal};

/// The size of the buffer of a value: the longest value, a final `\r\n`, and one byte that tells a
/// longer input.
pub(super) const BUFFER: usize = NodeSecret::LARGEST + 3;

/// What a read gave: the value or why there is none, and whether the terminal may have kept its
/// echo off after it, which is said on every path.
pub(crate) struct Read {
    pub(crate) value: Result<Secret, Unread>,
    pub(crate) echo_kept_off: bool,
}

/// Why no value came.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unread {
    Bad(BadValue),
    NotUtf8,
    /// A read of the input failed, with its code.
    Input(Option<i32>),
    /// The terminal did not turn its echo off.
    Echo(Option<i32>),
    /// The question could not be shown.
    Prompt(Option<i32>),
    /// The signals at the question could not be handled, so a Ctrl-C could leave the echo off.
    Signals(Option<i32>),
    Cancelled,
}

impl Unread {
    pub(super) fn stop(self) -> Stop {
        match self {
            Self::Bad(bad) => Stop::failed(format!("nothing changed: {bad}")),
            Self::NotUtf8 => Stop::failed("nothing changed: the value is not UTF-8"),
            Self::Input(code) => Stop::failed(format!(
                "nothing changed: standard input could not be read{}",
                code_of(code)
            )),
            Self::Echo(code) => Stop::failed(format!(
                "nothing changed: the terminal did not turn its echo off{}, so the value is not \
                 asked. Pipe it in, as in `tadoru secret set <name> < file`",
                code_of(code)
            )),
            Self::Prompt(code) => Stop::failed(format!(
                "nothing changed: the question could not be shown on the terminal{}. Pipe the \
                 value in, as in `tadoru secret set <name> < file`",
                code_of(code)
            )),
            Self::Signals(code) => Stop::failed(format!(
                "nothing changed: the signals of the terminal could not be handled{}, so the value \
                 is not asked. Pipe it in, as in `tadoru secret set <name> < file`",
                code_of(code)
            )),
            Self::Cancelled => Stop {
                text: String::from("cancelled, and nothing was written"),
                code: CANCELLED,
            },
        }
    }
}

fn code_of(code: Option<i32>) -> String {
    code.map(|code| format!(" (os error {code})"))
        .unwrap_or_default()
}

/// Read the value of `secret` from `input`. On a terminal it asks on `prompt` with the echo off.
/// One final `\n` or `\r\n` is removed, and the rule of a value holds the rest.
pub(crate) fn read_value(
    input: BorrowedFd<'_>,
    prompt: BorrowedFd<'_>,
    secret: impl Into<ServerSecret>,
) -> Read {
    let secret = secret.into();
    match std::io::IsTerminal::is_terminal(&input) {
        false => Read {
            value: read_bytes(input).and_then(|bytes| value_of(bytes, secret)),
            echo_kept_off: false,
        },
        true => terminal(input, prompt, secret),
    }
}

/// The bytes of `input` until its end, with one final line break removed. An input that fills the
/// buffer is refused at once, and the rest of it is not read.
fn read_bytes(input: BorrowedFd<'_>) -> Result<Zeroizing<Vec<u8>>, Unread> {
    let mut bytes = Zeroizing::new(vec![0u8; BUFFER]);
    let mut filled = 0;
    loop {
        if filled == bytes.len() {
            return Err(Unread::Bad(BadValue::TooLong));
        }
        match rustix::io::read(input, &mut bytes[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(Errno::INTR) => {}
            Err(errno) => return Err(Unread::Input(Some(errno.raw_os_error()))),
        }
    }
    bytes.truncate(filled);
    trim(&mut bytes);
    Ok(bytes)
}

/// Remove one final `\n` or `\r\n`, and nothing more.
pub(super) fn trim(bytes: &mut Zeroizing<Vec<u8>>) {
    let length = bytes.len();
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(length - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(length - 1);
    }
}

/// The bytes as a value of `secret`, or why they cannot be one.
pub(super) fn value_of(
    bytes: Zeroizing<Vec<u8>>,
    secret: impl Into<ServerSecret>,
) -> Result<Secret, Unread> {
    let value = Secret::from_utf8(bytes).ok_or(Unread::NotUtf8)?;
    secret.into().check(&value).map_err(Unread::Bad)?;
    Ok(value)
}
