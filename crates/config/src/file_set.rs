//! The files a generation is made from: the set, the digest of each file, and the scope of a file.
//! The checks of a set read them, and the generations store them.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Whether a file travels with the node or with the cluster.
///
/// Every file carries this because a generation holds both. One holding only
/// shared files could not describe what this node runs, and one that travelled
/// whole would carry `node.toml` to a peer and tell it to listen on this node's
/// addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Stays on this machine. `node.toml` and `bootstrap.toml`.
    Local,
    /// Replicated to every node in a cluster. Everything else.
    Shared,
}

/// The files a generation is made from: a relative path, its bytes, its scope.
pub type FileSet = BTreeMap<PathBuf, (Vec<u8>, Scope)>;

/// The SHA-256 digest of each file of a set, by its path, as a manifest holds it.
pub type Digests = BTreeMap<PathBuf, [u8; 32]>;

pub(crate) fn digest_of(contents: &[u8]) -> [u8; 32] {
    Sha256::digest(contents).into()
}
