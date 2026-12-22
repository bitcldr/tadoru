//! The rows of the ledger of a change whose request names a setting of transfers over TLS.
//!
//! The text of such a request can hold a key pasted into the wrong field, and a row of the ledger
//! is kept, backed up and listed to a viewer. The route that takes the request holds a
//! [`WithheldRows`] while the applier judges the change on its thread, so the row that the applier
//! writes names the file of the change alone, and a refusal keeps its place by the keys of the
//! files and fixed words. Every other change keeps its row as it is.

use std::cell::Cell;
use std::marker::PhantomData;

use crate::Payload;

thread_local! {
    /// Whether a [`WithheldRows`] lives on this thread.
    static HELD: Cell<bool> = const { Cell::new(false) };
}

/// While it lives, each row that the applier writes on this thread names the file of its change
/// alone ([`withheld_summary`]), and the words of a refusal in it are fixed. It stays on the thread
/// that made it, as the applier judges a change on the thread that submits it.
#[derive(Debug)]
#[must_use = "the rows are withheld while it lives"]
pub struct WithheldRows {
    /// Whether one lived before, to put back at the drop.
    before: bool,
    /// Not `Send`: the mark is of this thread.
    _thread: PhantomData<*const ()>,
}

impl WithheldRows {
    /// Withhold the rows of this thread until the drop.
    pub fn enter() -> Self {
        let before = HELD.with(|held| held.replace(true));
        Self {
            before,
            _thread: PhantomData,
        }
    }
}

impl Drop for WithheldRows {
    fn drop(&mut self) {
        HELD.with(|held| held.set(self.before));
    }
}

/// Whether the rows of this thread are withheld.
pub(crate) fn held() -> bool {
    HELD.with(Cell::get)
}

/// The words of a refusal in a row that is withheld, where the refusal's own words are not fixed.
pub(crate) const ROW_WORDS: &str = "the change is refused. Its request names a setting of \
                                    transfers over TLS, so this row repeats no part of it";

/// The setting and the words of `invalid` in a row: as they are, or where the row is withheld,
/// the place by the keys of the files alone ([`settings::xot_input::kept_place`]) and the words
/// where they are fixed ([`settings::xot_input::is_fixed`]), else [`ROW_WORDS`].
pub(crate) fn invalid_words(invalid: &settings::error::ConfigError) -> (Option<String>, String) {
    if !held() {
        return (invalid.setting.clone(), invalid.problem.clone());
    }
    let setting = invalid
        .setting
        .as_deref()
        .and_then(settings::xot_input::kept_place);
    let problem = match settings::xot_input::is_fixed(&invalid.problem) {
        true => invalid.problem.clone(),
        false => String::from(ROW_WORDS),
    };
    (setting, problem)
}

/// The summary of the row of a change whose request names a setting of transfers over TLS: the
/// file of the change alone, the first one of a batch, as no part of the request shows.
pub fn withheld_summary(payload: &Payload) -> String {
    fn file_of(payload: &Payload) -> Option<&std::path::Path> {
        match payload {
            Payload::Set { path, .. }
            | Payload::Unset { path, .. }
            | Payload::ReplaceFile { path, .. }
            | Payload::CreateFile { path, .. }
            | Payload::ReplaceBytes { path, .. }
            | Payload::CreateBytes { path, .. }
            | Payload::DeleteFile { path } => Some(path),
            Payload::Batch(members) => members.first().and_then(file_of),
            _ => None,
        }
    }
    let file = file_of(payload).map_or_else(String::new, |path| format!(" {}", path.display()));
    format!(
        "change{file}, with its settings left out: the request names a setting of transfers over \
         TLS"
    )
}

/// The summary of the row of `payload`: [`withheld_summary`] where the rows of this thread are
/// withheld, else [`super::ids::summarize`].
pub(crate) fn summary_of(payload: &Payload) -> String {
    match held() {
        true => withheld_summary(payload),
        false => super::ids::summarize(payload),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// The rows withhold while the mark lives, on its thread alone, and nest. Control: no mark,
    /// the summary of the change. Break: the mark set and not put back at the drop.
    #[test]
    fn the_mark_lives_on_its_thread_alone() {
        let set = Payload::Set {
            path: PathBuf::from("zones/home/zone.toml"),
            setting: String::from("default_ttl"),
            value: String::from("60"),
        };
        assert!(summary_of(&set).contains("default_ttl"));
        {
            let _outer = WithheldRows::enter();
            {
                let _inner = WithheldRows::enter();
            }
            assert_eq!(
                summary_of(&set),
                "change zones/home/zone.toml, with its settings left out: the request names a \
                 setting of transfers over TLS"
            );
            let other = std::thread::spawn(held).join().unwrap();
            assert!(!other);
        }
        assert!(!held());
        assert!(summary_of(&set).contains("default_ttl"));
    }
}
