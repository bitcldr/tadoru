//! The settings whose change to a wider word takes a proof with a code of the phone.
//!
//! Such a setting asks more accounts for a second factor. An admin who widens it with a password alone, or
//! with the last recovery code, can lock themselves out over the network. The code of the phone shows that the
//! phone, the key of the second factors and the clock of the server work at that moment.
//!
//! The applier asks it and not a route, because a rollback brings an older file back and names none.

use std::path::Path;
use std::sync::Arc;

use settings::live::Snapshot;
use tadoru_core::Revision;
use tadoru_core::rights::{Touched, Word};

use super::{ConfigManager, Side, Unread, fresh_set};

/// One setting with a word, at the top of its file.
pub(in crate::command) struct Wider {
    pub(in crate::command) file: &'static str,
    pub(in crate::command) key: &'static str,
    /// Each value that the file can hold, as TOML writes it, from the narrowest to the widest. The first one is
    /// the default.
    pub(in crate::command) words: &'static [&'static str],
    /// The place in `words` of the value that a snapshot has.
    pub(in crate::command) published: fn(&Snapshot) -> usize,
}

/// The settings of this build. A key that gets such words goes in here with the change that brings it.
pub(in crate::command) const WIDER: &[Wider] = &[];

impl Wider {
    /// The place of the value that `side` holds. A value that is no word of the table is past the widest one.
    fn place(&self, side: &Side<'_>) -> Result<usize, Unread> {
        Ok(match side.setting(Path::new(self.file), self.key)? {
            None => 0,
            Some(value) => {
                let written = value.to_string();
                let mut words = self.words.iter();
                words
                    .position(|word| *word == written)
                    .unwrap_or(self.words.len())
            }
        })
    }

    /// Whether `after` has a wider word than what runs. `before` is `None` where no record says what runs. Then,
    /// and where its file does not read, `published` says it, and else the narrowest word stands. A new file that
    /// does not read counts as the widest one. So whatever is not known asks for more.
    ///
    /// An answer of before compares two records. Its first try was asked, so there a file that does not read
    /// asks for nothing.
    fn widens(
        &self,
        before: Option<&Side<'_>>,
        after: &Side<'_>,
        published: Option<&Snapshot>,
    ) -> bool {
        let file = Path::new(self.file);
        if before.is_some_and(|before| before.digest(file) == after.digest(file)) {
            return false;
        }
        let is = match self.place(after) {
            Ok(is) => is,
            Err(Unread) if fresh_set(after) => self.words.len(),
            Err(Unread) => return false,
        };
        let was = match before.map(|before| self.place(before)) {
            // A word past the widest ran in no revision of this build, so it says nothing.
            Some(Ok(was)) if was < self.words.len() => was,
            Some(Err(Unread)) if !fresh_set(after) => return false,
            Some(_) | None => published.map_or(0, self.published),
        };
        was < is
    }
}

impl ConfigManager {
    /// Add what a change from `before` to `after` needs for a wider word, where it has one. `current` is the
    /// revision that runs, or `None` for an answer of before.
    pub(super) fn touch_wider(
        &self,
        out: &mut Vec<Touched>,
        before: Option<&Side<'_>>,
        after: &Side<'_>,
        current: Option<Revision>,
    ) {
        let published: Option<Arc<Snapshot>> = current.and_then(|revision| {
            let live = self.live.as_ref()?.snapshot();
            (live.revision == revision).then_some(live)
        });
        let mut settings = super::super::hooks::wider(&self.hooks).iter();
        if settings.any(|setting| setting.widens(before, after, published.as_deref())) {
            out.push(Touched::AdminOnly {
                needs: Word::ProofByPhone,
            });
        }
    }
}
