//! The key `zonemd` of a secondary in `zone.toml`, and of `[zones]` in `server.toml`: what a copy
//! of the zone needs of its ZONEMD record (RFC 8976) before it loads.
//!
//! A secondary that names no value takes the one of `[zones]`, and `[zones]` that names none takes
//! `verify`. A primary, a stub and a catalog zone copy nothing, so each of them refuses the key.

use std::path::Path;

use crate::error::ConfigError;

/// What a copy of a secondary zone needs of its ZONEMD record to load.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ZonemdPolicy {
    /// No verification runs, and the copy loads whatever its ZONEMD says.
    Off,
    /// Where the apex of the copy holds a ZONEMD record with a pair of scheme and hash algorithm
    /// that this build supports, the copy must match it. A copy with no such record loads.
    #[default]
    Verify,
    /// The copy must match a ZONEMD record of its apex. A copy with none, or with no supported
    /// pair, is refused.
    Require,
}

impl ZonemdPolicy {
    /// The words of the key, in the order of the file and the manual.
    pub const WORDS: [&'static str; 3] = ["off", "verify", "require"];

    /// The value of a word of the file, or `None` for a word that is not one of [`Self::WORDS`].
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "off" => Some(Self::Off),
            "verify" => Some(Self::Verify),
            "require" => Some(Self::Require),
            _ => None,
        }
    }

    /// The word that a file writes for this value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Verify => "verify",
            Self::Require => "require",
        }
    }

    /// Whether a copy of a secondary loads only with the word of its parent: every copy under
    /// `require`, and under `verify` one that is `signed`, which holds the records of a signer. A
    /// copy that lost those records loads under `verify`, as a zone that no signer keeps does.
    #[must_use]
    pub fn asks_parent(self, signed: bool) -> bool {
        match self {
            Self::Off => false,
            Self::Verify => signed,
            Self::Require => true,
        }
    }
}

/// The value of `word`, written at `setting` of `file`, or its refusal, which names the setting.
pub(crate) fn policy_of(
    file: &Path,
    setting: &str,
    word: &str,
) -> Result<ZonemdPolicy, ConfigError> {
    ZonemdPolicy::parse(word).ok_or_else(|| {
        ConfigError::invalid(
            file,
            setting,
            format!(
                "is {word:?}, and the values are {}",
                ZonemdPolicy::WORDS.join(", ")
            ),
        )
    })
}
