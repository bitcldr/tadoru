//! The codes of the words of the closed sets, fixed for version 1 of the form.
//!
//! A column of words holds one byte for each row. The code 0 is "none" in a column that can be
//! empty, and a column that cannot refuses it. The matches are exhaustive, so a new word of an
//! enum does not build until it has its code here, and a code once given is never given again.

use tadoru_core::{Transport, Validation};

use super::Fault;
use super::wire::{In, Out};
use crate::{BlockOrigin, Kind, PolicyState, Source};

/// The state that the chain of trust judged, as the column `dnssec` holds it: the word of a
/// [`Validation`], with no reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dnssec {
    Unchecked,
    Secure,
    Insecure,
    Bogus,
    Indeterminate,
}

impl Dnssec {
    pub const fn of(validation: Validation) -> Self {
        match validation {
            Validation::Unchecked => Self::Unchecked,
            Validation::Secure => Self::Secure,
            Validation::Insecure(_) => Self::Insecure,
            Validation::Bogus(_) => Self::Bogus,
            Validation::Indeterminate(_) => Self::Indeterminate,
        }
    }

    /// The word of the column, the one that [`Validation::word`] gives.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Unchecked => "unchecked",
            Self::Secure => "secure",
            Self::Insecure => "insecure",
            Self::Bogus => "bogus",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// A word of a closed set and its code of one byte.
pub(super) trait Word: Sized + Copy {
    fn code(self) -> u8;
    fn of_code(code: u8) -> Option<Self>;
}

/// A word that the row must hold.
pub(super) fn write<W: Word>(out: &mut Out, word: W) {
    out.byte(word.code());
}

/// A word that the row can leave out.
pub(super) fn write_some<W: Word>(out: &mut Out, word: Option<W>) {
    out.byte(word.map_or(0, Word::code));
}

pub(super) fn read<W: Word>(stream: &mut In<'_>) -> Result<W, crate::frame::Refusal> {
    let code = stream.byte()?;
    W::of_code(code).ok_or_else(|| stream.fault(Fault::Code))
}

pub(super) fn read_some<W: Word>(stream: &mut In<'_>) -> Result<Option<W>, crate::frame::Refusal> {
    match stream.byte()? {
        0 => Ok(None),
        code => W::of_code(code)
            .map(Some)
            .ok_or_else(|| stream.fault(Fault::Code)),
    }
}

impl Word for Source {
    fn code(self) -> u8 {
        match self {
            Self::Cache => 1,
            Self::Stale => 2,
            Self::Synthesized => 3,
            Self::Forwarded => 4,
            Self::Recursed => 5,
            Self::Local => 6,
            Self::Blocked => 7,
        }
    }

    fn of_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Cache,
            2 => Self::Stale,
            3 => Self::Synthesized,
            4 => Self::Forwarded,
            5 => Self::Recursed,
            6 => Self::Local,
            7 => Self::Blocked,
            _ => return None,
        })
    }
}

impl Word for PolicyState {
    fn code(self) -> u8 {
        match self {
            Self::Applied => 1,
            Self::Bypassed => 2,
            Self::Disabled => 3,
            Self::GroupOff => 4,
        }
    }

    fn of_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Applied,
            2 => Self::Bypassed,
            3 => Self::Disabled,
            4 => Self::GroupOff,
            _ => return None,
        })
    }
}

impl Word for BlockOrigin {
    fn code(self) -> u8 {
        match self {
            Self::Source => 1,
            Self::Baseline => 2,
            Self::Group => 3,
            Self::Regex => 4,
            Self::Canary => 5,
            Self::PrivateRelay => 6,
        }
    }

    fn of_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Source,
            2 => Self::Baseline,
            3 => Self::Group,
            4 => Self::Regex,
            5 => Self::Canary,
            6 => Self::PrivateRelay,
            _ => return None,
        })
    }
}

impl Word for Kind {
    fn code(self) -> u8 {
        match self {
            Self::Query => 1,
            Self::Update => 2,
        }
    }

    fn of_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Query),
            2 => Some(Self::Update),
            _ => None,
        }
    }
}

impl Word for Dnssec {
    fn code(self) -> u8 {
        match self {
            Self::Unchecked => 1,
            Self::Secure => 2,
            Self::Insecure => 3,
            Self::Bogus => 4,
            Self::Indeterminate => 5,
        }
    }

    fn of_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Unchecked,
            2 => Self::Secure,
            3 => Self::Insecure,
            4 => Self::Bogus,
            5 => Self::Indeterminate,
            _ => return None,
        })
    }
}

/// Every transport, each at the place of its code less one: the order of the counts of the
/// transports in a set of counters.
pub(super) const TRANSPORTS: [Transport; 6] = [
    Transport::Udp,
    Transport::Tcp,
    Transport::Tls,
    Transport::Https,
    Transport::Quic,
    Transport::Http3,
];

impl Word for Transport {
    fn code(self) -> u8 {
        match self {
            Self::Udp => 1,
            Self::Tcp => 2,
            Self::Tls => 3,
            Self::Https => 4,
            Self::Quic => 5,
            Self::Http3 => 6,
        }
    }

    fn of_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Udp,
            2 => Self::Tcp,
            3 => Self::Tls,
            4 => Self::Https,
            5 => Self::Quic,
            6 => Self::Http3,
            _ => return None,
        })
    }
}

/// The AA bit, which a row can leave out: 1 for false and 2 for true.
impl Word for bool {
    fn code(self) -> u8 {
        match self {
            false => 1,
            true => 2,
        }
    }

    fn of_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        }
    }
}
