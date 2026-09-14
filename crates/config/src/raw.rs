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

// These two types are also what the management API answers with for `GET /api/server`
// and `GET /api/node`, so they carry `ToSchema` and every field carries its range in a
// doc comment. The schema document is generated from the handlers' own types
// (`09-http-api.md`), and a reader of it needs the same table the default file has. The
// alternative was a second pair of types in the `api` crate, which is one shape written
// twice and two shapes as soon as somebody adds a setting to one.

/// `node.toml`: what this machine does.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// Where to answer DNS, on UDP and TCP for every entry. An address with a port
    /// after it, or without one to default to 5300. A name, a wildcard address and
    /// port zero are all refused. The default is `["127.0.0.1:5300"]`.
    pub listen: Option<Vec<String>>,
    /// Where Prometheus reads, as one address, or an empty string to turn it off. The
    /// default is `127.0.0.1:9153`. Turning it on takes effect at once, and an address
    /// that cannot be bound is logged rather than refused: the revision still stands.
    /// Moving it and turning it off take effect at the next start, because the exporter
    /// installs a process-wide recorder that keeps one address for the life of the
    /// process.
    pub metrics_listen: Option<String>,
    /// Where the management API listens on the network. Refused today, whatever it
    /// says: the API keeps to its socket until the transports carry TLS (ADR-018).
    pub api_listen: Option<String>,
    /// How many UDP workers to run, each with its own socket. 0 to 256, and zero means
    /// one per core, which is the default.
    pub udp_workers: Option<u32>,
}

/// `server.toml`: how this server resolves.
#[derive(Debug, Default, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// Where to send a question this server cannot answer. An address with a port after
    /// it, or without one to default to 53. A name is refused, because resolving one
    /// needs the resolver this list configures. Empty by default, which answers
    /// NXDOMAIN for every name this server does not hold.
    pub forwarders: Option<Vec<String>>,
    /// How long one resolution takes at most, across every attempt, in milliseconds.
    /// 100 to 10000, and 3000 by default.
    pub resolution_deadline_ms: Option<u64>,
    /// How long to wait for one upstream before trying elsewhere, in milliseconds. 100
    /// to 10000, and 2000 by default. It must not outlive `resolution_deadline_ms`.
    pub upstream_timeout_ms: Option<u64>,
    /// How many attempts after the first failure. 0 to 10, and 2 by default. Every
    /// upstream is tried at least once whatever this says.
    pub max_retries: Option<u32>,
    /// How far one measurement moves an upstream's average round-trip time, in
    /// hundredths. 1 to 100, and 20 by default.
    pub latency_alpha: Option<u32>,
    /// How much memory the cache accounts for, in bytes. At least 32768, and 67108864
    /// by default. The cache divides it between shards, so a budget near the floor
    /// leaves each shard very little.
    pub cache_bytes: Option<u64>,
    /// The shortest time to live an answer is stored with, in seconds. 0 to 86400, and
    /// 0 by default. It must not exceed `maximum_ttl`.
    pub minimum_ttl: Option<u32>,
    /// The longest, in seconds, so a week-long answer cannot pin a name that changed.
    /// 60 to 604800, and 86400 by default.
    pub maximum_ttl: Option<u32>,
    /// How long a resolution failure is remembered, in seconds (RFC 9520). 1 to 300,
    /// and 60 by default.
    pub failure_ttl: Option<u32>,
    /// Whether the query log stores the name that was asked for. On by default, and
    /// turning it off stops new rows carrying it.
    pub store_names: Option<bool>,
    /// Whether the query log stores the address that asked. On by default.
    pub store_clients: Option<bool>,
    /// How long a query log row is kept, in days. 1 to 3650, and 30 by default.
    pub retention_days: Option<u32>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Every setting these two files carry, as the names a TOML file spells.
    fn settings<T: serde::Serialize>(file: &T) -> Vec<String> {
        let value = serde_json::to_value(file).unwrap();
        value
            .as_object()
            .expect("a configuration file is an object")
            .keys()
            .cloned()
            .collect()
    }

    /// Every setting with the default the server uses, written the way TOML writes it.
    ///
    /// From the checked default rather than from the raw one, because the raw type's
    /// default is `None` everywhere and says nothing about what the server runs.
    fn defaults() -> Vec<(String, String)> {
        // The checked types, whose defaults are the values the server runs on. `Node`
        // and `Server` in this module are the raw ones, and their default is `None`
        // everywhere.
        let node = crate::node::Node::default();
        let server = crate::server::Server::default();
        let mut out = Vec::new();
        for file in [
            toml::Value::try_from(Node::from(&node)).unwrap(),
            toml::Value::try_from(Server::from(&server)).unwrap(),
        ] {
            let table = file.as_table().expect("a file is a table").clone();
            for (setting, value) in table {
                out.push((setting, value.to_string()));
            }
        }
        out
    }

    /// The manual names every setting, and names nothing that is not one.
    ///
    /// `manual/configuration.md` is written rather than generated, because a table of
    /// ranges reads better than anything a renderer produces. The list of settings is
    /// still the code's, so this test owns it: a setting added here without its row
    /// fails the build, and so does a row for a setting that is gone.
    #[test]
    fn the_manual_names_every_setting() {
        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("the workspace root is two directories up")
            .join("manual/configuration.md");
        let text = std::fs::read_to_string(&page).expect("the manual page is there");

        let mut named = Vec::new();
        for setting in settings(&Node::default())
            .into_iter()
            .chain(settings(&Server::default()))
        {
            // In a table cell, as code. A mention in prose is not a row.
            if !text.contains(&format!("| `{setting}`")) {
                named.push(setting);
            }
        }
        assert!(
            named.is_empty(),
            "manual/configuration.md has no row for {named:?}"
        );

        // The other direction: a row for something these files do not carry.
        let known: Vec<String> = settings(&Node::default())
            .into_iter()
            .chain(settings(&Server::default()))
            .collect();
        for line in text.lines().filter(|line| line.starts_with("| `")) {
            let setting = line
                .trim_start_matches("| `")
                .split('`')
                .next()
                .unwrap_or_default();
            assert!(
                known.iter().any(|name| name == setting),
                "manual/configuration.md has a row for `{setting}`, which is not a setting"
            );
        }
    }

    /// The default in each row is the default the server uses.
    ///
    /// A row that names the setting and lies about its default is worse than no row:
    /// somebody sets a value believing they are changing something. The range and the
    /// prose are still nobody's but the writer's, which `manual/README.md` says.
    #[test]
    fn the_manual_says_the_real_default() {
        let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("the workspace root is two directories up")
            .join("manual/configuration.md");
        let text = std::fs::read_to_string(&page).expect("the manual page is there");

        let mut wrong = Vec::new();
        for (setting, default) in defaults() {
            let Some(row) = text
                .lines()
                .find(|line| line.starts_with(&format!("| `{setting}`")))
            else {
                continue; // `the_manual_names_every_setting` is the test for a missing row.
            };
            let said = row
                .split('|')
                .nth(2)
                .unwrap_or_default()
                .trim()
                .trim_matches('`')
                .to_string();
            if said != default {
                wrong.push(format!(
                    "`{setting}` says {said} and the default is {default}"
                ));
            }
        }
        assert!(wrong.is_empty(), "manual/configuration.md: {wrong:?}");
    }
}
