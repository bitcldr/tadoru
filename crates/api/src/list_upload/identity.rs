//! What names the command of an upload (`11-console-parity/02-allow-and-block-lists.md`, "The
//! identity", review AB-P-004).
//!
//! The command is named by what the request asks for, not by the state that it meets, as the zone
//! import names its own (`zone_import::identity_of`). So a creation and a replacement of one text
//! are one command, and a key sent again with another text, another action or another accept is
//! another command (ADR-337 point 9).

use std::path::PathBuf;
use std::sync::Arc;

use blocklist::{Action, Checksum, SourceId};

/// The text of an uploaded list with its SHA-256 and its blake3 checksum, made together so they
/// cannot disagree.
#[derive(Debug, Clone)]
pub struct ListText {
    text: Arc<String>,
    digest: [u8; 32],
    checksum: Checksum,
}

impl ListText {
    /// Take `text`, and hash it. 16 MiB takes tens of milliseconds, so the route calls this on a
    /// blocking thread that keeps a clone of the `Charge` of the body.
    pub fn new(text: String) -> Self {
        // The SHA-256 as the record of a revision names the digest of each file. The function
        // lives with the zone import, which first needed it, and it is the one of the manifest.
        let digest = config::zone_import::digest(text.as_bytes());
        // The checksum of `last_attempt.refused` and of `list-shrinks`, which `accept` names.
        let checksum = Checksum::new(*blake3::hash(text.as_bytes()).as_bytes());
        Self {
            text: Arc::new(text),
            digest,
            checksum,
        }
    }

    /// The text, as the check of the list takes it.
    pub fn text(&self) -> &Arc<String> {
        &self.text
    }

    /// The SHA-256 of the text.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// The blake3 checksum of the text, as `list-shrinks` and `last_attempt.refused` give it.
    pub fn checksum(&self) -> &Checksum {
        &self.checksum
    }

    /// The text for the payload: without a copy where nothing else holds it, and else a copy.
    pub fn into_content(self) -> String {
        Arc::try_unwrap(self.text).unwrap_or_else(|shared| (*shared).clone())
    }
}

/// What an upload asks for, which names its command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The id of the source, from the path of the request.
    pub source: SourceId,
    /// `action` of the query, or `None` where the query names none.
    pub action: Option<Action>,
    /// `accept` of the query, or `None` where the query names none.
    pub accept: Option<Checksum>,
}

/// `blocklists/<id>.txt`, the place of the list of an upload of source `id`.
pub fn place_of(id: &SourceId) -> PathBuf {
    PathBuf::from(format!("blocklists/{id}.txt"))
}

/// The payload that names the command of the upload of `text` as `asked`, whatever the revision
/// holds when it lands.
///
/// One batch, with one member for each part that the request names, in this order: the list
/// file with the SHA-256 of the text in place of the text, a `Set` named `action` of
/// `blocking.toml` with the word of the query, and a `Set` named `accept` of the list file with
/// its checksum. The hash of a command takes the tag and the length of each member, so an absent
/// action, `block` and `allow` are three commands. No other route names its command by a batch
/// that starts with a list file whose content is `sha256:<hex>`. Nothing applies this payload: the
/// route submits the batch of the upload under the id of this one.
pub fn identity_of(asked: &Asked, text: &ListText) -> config::Payload {
    let place = place_of(&asked.source);
    let mut parts = vec![config::Payload::ReplaceFile {
        path: place.clone(),
        content: format!("sha256:{}", hex(text.digest())),
    }];
    if let Some(action) = asked.action {
        parts.push(config::Payload::Set {
            path: PathBuf::from(config::blocking::FILE),
            setting: String::from("action"),
            value: format!("\"{}\"", action.word()),
        });
    }
    if let Some(accept) = &asked.accept {
        parts.push(config::Payload::Set {
            path: place,
            setting: String::from("accept"),
            value: format!("\"{accept}\""),
        });
    }
    config::Payload::Batch(parts)
}

/// `bytes` as lowercase hexadecimal digits.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
