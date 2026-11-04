//! A text as a `toml_edit` document, read first by the reader of the `toml` crate, which reads
//! every generation.
//!
//! `toml_edit` 0.23.10, the version that `Cargo.lock` pins, panics on some text that does not
//! read. Where it recovers from a broken value, it keeps a value with no place in the text, and a
//! later dotted key of the same name meets `expect("all items have spans")` in its parser. Five
//! bytes are enough: `==\n.=`. The fuzz target `setting_write` found it. A valid file reaches it
//! too, because an `Unset` reads the lines that comment a setting out as TOML of their own, so two
//! comment lines such as `# max_retries = =` and `# max_retries.a = 1` panicked the write path.
//!
//! The reader of the `toml` crate refuses each such text with an error, and keeps a place for
//! every value it reads. So every document that the write path, and the import of `tadoru
//! blocklist`, reads with `toml_edit` goes through here: a text that either reader refuses is
//! refused, with the words of the reader that refused it. What passes is a text that both readers
//! take. This guards against the defect of the pinned versions. It does not prove `toml_edit` free
//! of every panic. Its move to a version that keeps a place for such a value is a task of
//! `docs/03-config-store-and-api/04-command-write-path.md`.

/// Why a text does not read as a TOML document.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The reader of the `toml` crate refused it, and `toml_edit` did not see it.
    #[error(transparent)]
    Strict(toml::de::Error),
    /// The reader of the `toml` crate took it, and `toml_edit` refused it.
    #[error(transparent)]
    Edit(toml_edit::TomlError),
}

/// `text` as a document to change, where both readers take it.
pub fn editable(text: &str) -> Result<toml_edit::DocumentMut, Unread> {
    strict(text)?;
    text.parse().map_err(Unread::Edit)
}

/// `text` as a document that gives the place of each key and value in it, where both readers take
/// it.
pub(crate) fn spanned<S: AsRef<str>>(text: S) -> Result<toml_edit::Document<S>, Unread> {
    strict(text.as_ref())?;
    #[allow(
        clippy::disallowed_methods,
        reason = "this is the read that clippy.toml names"
    )]
    let read = toml_edit::Document::parse(text);
    read.map_err(Unread::Edit)
}

/// The read of the `toml` crate, whose result is not kept: only its refusal counts.
fn strict(text: &str) -> Result<(), Unread> {
    toml::from_str::<toml::Table>(text)
        .map(drop)
        .map_err(Unread::Strict)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
