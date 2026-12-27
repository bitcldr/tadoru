//! `[audit]` of `server.toml`: how long the server keeps who did what.
//!
//! An admin alone changes it, because a short time takes the traces of somebody away.

use std::path::Path;

use crate::check;
use crate::error::ConfigError;
use crate::raw;
use crate::rules::{Rule, between};

/// The days that `keep_days` allows. Under a month a person who comes back from a holiday finds
/// nothing, and ten years is the bound of the counts of the query log too.
pub const KEEP_DAYS: (u32, u32) = (30, 3650);

/// The rule of each key of `[audit]`, by its dotted name.
pub const RULES: &[Rule] = &[Rule::of("audit.keep_days", &[between(KEEP_DAYS)])];

/// `[audit]`, checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Audit {
    keep_days: u32,
}

impl Default for Audit {
    fn default() -> Self {
        Self { keep_days: 365 }
    }
}

impl Audit {
    pub(crate) fn validate(raw: Option<raw::Audit>, file: &Path) -> Result<Self, ConfigError> {
        let Some(days) = raw.and_then(|raw| raw.keep_days) else {
            return Ok(Self::default());
        };
        let keep_days = check::in_range(file, "audit.keep_days", days, KEEP_DAYS, " days")?;
        Ok(Self { keep_days })
    }

    /// How many days the audit keeps an entry.
    pub fn keep_days(self) -> u32 {
        self.keep_days
    }
}

impl From<Audit> for raw::Audit {
    fn from(audit: Audit) -> Self {
        Self {
            keep_days: Some(audit.keep_days),
        }
    }
}
