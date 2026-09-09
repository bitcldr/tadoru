//! The shape of the file, before anything is checked.
//!
//! One struct per config file. Every field is `Option`, and every field takes
//! the most permissive type the value can be written as: an address is a
//! `String` here, not a `SocketAddr`.
//!
//! Both choices are the same choice. A missing value and a written-out default
//! must take one path, so defaults are applied in the conversion rather than by
//! `serde`. A bad address must produce a message naming the setting and the
//! entry, and `serde` produces one naming a type. Neither can happen if the raw
//! type already knows what a good value is.
//!
//! `deny_unknown_fields` on each, because a key the server does not know is
//! almost always a typo in a key it does know. Ignoring it means the setting
//! silently does nothing, which is the failure this crate exists to prevent.
//!
//! These types also serialize. Writing a file is not this crate's job
//! (`04-command-write-path.md` owns that), but turning a domain value back into
//! the shape of the file is: it is how the test proves the default file names
//! every setting the code has, and it is what the write path will need.
//!
//! See `docs/03-config-store-and-api/02-config-files.md`.

use serde::{Deserialize, Serialize};

/// `node.toml`: what this machine does.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub listen: Option<Vec<String>>,
    pub metrics_listen: Option<String>,
    pub api_listen: Option<String>,
    pub udp_workers: Option<u32>,
}

/// `server.toml`: how this server resolves.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub forwarders: Option<Vec<String>>,
    pub resolution_deadline_ms: Option<u64>,
    pub upstream_timeout_ms: Option<u64>,
    pub max_retries: Option<u32>,
    pub latency_alpha: Option<u32>,
    pub cache_bytes: Option<u64>,
    pub minimum_ttl: Option<u32>,
    pub maximum_ttl: Option<u32>,
    pub failure_ttl: Option<u32>,
    pub store_names: Option<bool>,
    pub store_clients: Option<bool>,
    /// How long a query log row is kept, in days.
    pub retention_days: Option<u32>,
}

/// `users.toml` as it is written: identities and roles, and nothing that proves
/// one.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Users {
    /// Keyed by name, because TOML refuses a duplicate key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<std::collections::BTreeMap<String, User>>,
}

/// One identity as the file writes it.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    /// `admin`, `operator` or `viewer`. Required: there is no safe default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// What to show a person instead of the name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}
