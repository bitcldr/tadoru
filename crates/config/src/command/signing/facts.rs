//! What the guard knows of the names that the store protects, and what it does where nothing says them.
//!
//! The running server holds the rows of the store. A command with the server stopped, such as a
//! rollback, reads them from the file. A file that does not read must not count as an empty one:
//! the change could take the signed zone away, and the next start would find no trace of it.

use std::sync::Arc;

use settings::error::ConfigError;
use state::{SerialWitness, WitnessLook};
use zone::ZoneId;

use super::guard::{GuardRefused, Protected, hooks, meta_of};
use super::lost::KEYS_DIR;
use crate::command::{CommandError, ConfigManager};
use crate::walk::{Directory, Refused};

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The names that the store protects, for the guard.
#[derive(Debug, Default)]
pub(super) struct Facts {
    pub(super) protected: Arc<Protected>,
    /// Why nothing says each of them, with no open store.
    unknown: Option<String>,
    /// Whether a zone can have keys, where nothing says each name.
    has_keys: bool,
}

impl Facts {
    fn known(protected: Arc<Protected>) -> Self {
        Self {
            protected,
            ..Self::default()
        }
    }

    /// Whether the guard can refuse a change. Where it cannot, no name is protected, no `zone.toml`
    /// gives a policy, and no zone has a key.
    pub(super) fn can_bar(&self) -> bool {
        self.has_keys || self.protected.can_bar()
    }
}

impl ConfigManager {
    /// The names that the store protects now, or why nothing says them.
    pub(super) fn facts(&self) -> Facts {
        if let Some(held) = self.witness_lock().as_ref() {
            return Facts::known(held.protected());
        }
        let mut facts = self.facts_on_the_disk().unwrap_or_else(|why| Facts {
            unknown: Some(why),
            ..Facts::default()
        });
        facts.has_keys = facts.unknown.is_some() && !self.has_no_keys();
        facts
    }

    fn facts_on_the_disk(&self) -> Result<Facts, String> {
        hooks::witness_looked()?;
        let look =
            SerialWitness::look(&self.roots.state.path).map_err(|error| error.to_string())?;
        match look {
            WitnessLook::Store { rows, .. } => Ok(Facts {
                protected: Arc::new(Protected::of(&rows.signing)),
                unknown: (rows.signing.lost.is_some())
                    .then(|| String::from("the facts of the signing are lost")),
                has_keys: false,
            }),
            // That build signed no zone.
            WitnessLook::Older { version } if version < state::DECISIONS_SINCE => {
                Ok(Facts::default())
            }
            WitnessLook::Older { version } => {
                Err(format!("an older build wrote it, at version {version}"))
            }
            WitnessLook::Damaged { problem } => Err(problem),
            WitnessLook::Orphans => Err(String::from("its file is gone")),
            WitnessLook::Absent => match self.control.witness_since() {
                Ok(None) if self.has_no_keys() => Ok(Facts::default()),
                Ok(_) => Err(String::from("it is gone")),
                Err(error) => Err(error.to_string()),
            },
        }
    }

    /// Whether no zone of this server has a directory for its keys. A look or a list that fails says
    /// nothing, so it is no such proof. A link on the way is a fault too: it can lead to a disk that is
    /// not there now. So is a directory that another one replaced while this looked.
    fn has_no_keys(&self) -> bool {
        self.lists_no_keys().unwrap_or(false)
    }

    fn lists_no_keys(&self) -> Result<bool, Refused> {
        let root = &self.roots.state.path;
        // The state directory itself can be a link.
        let root = std::fs::canonicalize(root).map_err(|error| Refused::Io(root.clone(), error))?;
        let mut held = Directory::root(&root)?;
        let mut above = Vec::new();
        let mut is_there = true;
        for name in std::path::Path::new(KEYS_DIR) {
            let next = match held.open(name) {
                Ok(next) => next,
                Err(Refused::Missing(_)) => {
                    is_there = false;
                    break;
                }
                Err(other) => return Err(other),
            };
            above.push((std::mem::replace(&mut held, next), name));
        }
        if is_there {
            for name in held.names()? {
                // The zone of any other name is none of this server.
                if name?.to_str().is_some_and(|name| ZoneId::new(name).is_ok()) {
                    return Ok(false);
                }
            }
        }
        while let Some((over, name)) = above.pop() {
            held.still_named(&over, name)?;
            held = over;
        }
        Ok(true)
    }

    /// Refuse a change of the zone `id` where nothing says whether this server served one signed.
    /// `has_policy` says whether a zone of this server has a policy, before or after the change. A
    /// server with no policy and no key signed nothing.
    ///
    /// # Errors
    ///
    /// [`GuardRefused::Other`], with why and with what helps.
    pub(super) fn refuse_unknown(
        &self,
        facts: &Facts,
        id: &ZoneId,
        has_policy: impl FnOnce() -> bool,
    ) -> Result<(), GuardRefused> {
        let Some(why) = &facts.unknown else {
            return Ok(());
        };
        if !facts.has_keys && !has_policy() {
            return Ok(());
        }
        Err(GuardRefused::Other(CommandError::Invalid(
            ConfigError::invalid(
                &self.roots.config.path.join(meta_of(id)),
                "signing",
                format!(
                    "belongs to zone {id}, which can be one that was served signed, because the \
                     serial witness does not say which zones this server signed: {why}. Start the \
                     server once, stop it, and then make this change again. If the change is \
                     refused again, the log of that start names the file to correct"
                ),
            ),
        )))
    }
}
