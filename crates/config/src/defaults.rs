//! The commented default files written on a first boot.
//!
//! The model is `kitty.conf`: every setting appears, commented out, at its
//! default, with prose above it saying what it does and what values it takes.
//! Somebody who opens the file learns the whole of what there is to set without
//! going anywhere else, and somebody who greps for lines that are not comments
//! sees exactly what they changed.
//!
//! Four conventions, and they are conventions rather than preferences:
//!
//! - Prose is `#:`, settings are `#`. One character tells them apart, which a
//!   tool that strips the documentation needs and so does a person.
//! - Every setting is commented out, at its default, so a fresh file sets
//!   nothing and an upgrade's improved default reaches whoever did not override
//!   it.
//! - Sections fold, with `#: Name {{{` and `#: }}}`.
//! - Every setting states its range and its unit in words.
//!
//! The text here is the source of the documentation, not a serialization of a
//! struct: a serialized struct loses the comments, and the comments are the
//! reason to open the file.
//!
//! See `docs/03-config-store-and-api/01-storage-roots.md`.

/// A config file this server writes on a first boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFile {
    Node,
    Server,
    Users,
}

impl ConfigFile {
    /// Every file a first boot writes, in the order they are written.
    pub const ALL: &'static [Self] = &[Self::Node, Self::Server, Self::Users];

    /// The name inside the config root.
    pub fn name(self) -> &'static str {
        match self {
            Self::Node => "node.toml",
            Self::Server => "server.toml",
            Self::Users => "users.toml",
        }
    }

    /// Whether this file's contents are settings whose names this build knows.
    ///
    /// `users.toml` is the first file that is not: it holds entries an operator
    /// names, so it ships with no settings at all and its prose documents the
    /// shape of one instead. `blocking.toml`, `clients.toml` and the zone files
    /// will be the same. The tests below need to know which kind a file is, or
    /// they demand a documented default for a setting that does not exist.
    pub const fn names_its_settings(self) -> bool {
        !matches!(self, Self::Users)
    }

    /// The documented default content.
    pub fn default_text(self) -> &'static str {
        match self {
            Self::Node => NODE,
            Self::Server => SERVER,
            Self::Users => USERS,
        }
    }
}

const NODE: &str = r#"#: node.toml - what this machine does.
#:
#: Node-local. Nothing here travels to another server in a cluster, because
#: every setting in this file is about this machine's own network.

#: Listening {{{

#: The addresses to answer DNS on, each with its port. Both UDP and TCP are
#: served on every one of them, because a client that gets a truncated answer
#: over UDP asks again over TCP and expects the same server to be there.
#:
#: Port 53 needs privilege that a development run does not have, which is why
#: the default is 5300. A packaged installation binds 53.
#:
#: A wildcard address is refused. Answering from an address the query did not
#: arrive on makes a client discard the reply, and a machine with more than one
#: address will do exactly that.

# listen = ["127.0.0.1:5300"]

#: Where the metrics endpoint listens, or empty to turn it off.
#:
#: On the loopback address by default: these numbers describe the inside of the
#: server and belong to whoever runs it.

# metrics_listen = "127.0.0.1:9153"

#: Where the management API listens on the network, or empty for the socket alone.
#:
#: The socket in the runtime directory is always served, and it is how the
#: command-line interface and a local dashboard reach this server. An address here
#: is an extra listener on the network.
#:
#: A server started with this set refuses to start, and says why. Authentication
#: exists, and it is what makes a network listener possible rather than safe: a
#: token or a session cookie sent over plain HTTP is one any machine on the path
#: can read and reuse. The encrypted transports of phase 08 lift this (ADR-018).

# api_listen = ""

#: }}}

#: Workers {{{

#: How many UDP workers to run, each with its own socket. Zero means one per
#: core, which is what a server should use.
#:
#: Between 0 and 256.

# udp_workers = 0

#: }}}
"#;

const SERVER: &str = r#"#: server.toml - how this server resolves.
#:
#: Shared. In a cluster every node runs the same copy of this file, because
#: nothing in it is about one machine.

#: Forwarding {{{

#: Where to send a question this server cannot answer itself. Each entry is an
#: address, with a port after it or left to default to 53. Names are not
#: accepted: a name needs a resolver to become an address, which is the thing
#: this list configures.
#:
#: With more than one, the fastest is preferred and the others keep receiving a
#: small share, so an upstream that recovers is noticed. Empty means this server
#: forwards nothing and answers only from its own data.

# forwarders = []

#: How long one resolution takes at most, across every attempt and every
#: upstream.
#:
#: The whole query is allowed this plus a small fixed amount for writing the
#: answer, so raising this raises how long a client waits before it is told the
#: server could not answer.
#:
#: Between 100 and 10000 milliseconds.

# resolution_deadline_ms = 3000

#: How long to wait for one upstream before trying somewhere else.
#:
#: Between 100 and 10000 milliseconds, and never more than the deadline above.

# upstream_timeout_ms = 2000

#: How many times to try again after the first attempt fails. Every configured
#: upstream is tried at least once whatever this says, so a longer list is not
#: cut short by a small number here.
#:
#: Between 0 and 10.

# max_retries = 2

#: How far one measurement moves an upstream's average round-trip time, in
#: hundredths. A fifth of the way is a long way: a single two second timeout
#: takes an average of one millisecond to four hundred, which is deliberate,
#: because an upstream that has just failed to answer is not the one to ask
#: next. It also means one lost packet costs an upstream its place for a while.
#:
#: Between 1 and 100 hundredths.

# latency_alpha = 20

#: }}}

#: Cache {{{

#: How much memory the cache accounts for. This is the number the cache can
#: measure, and it undercounts what the operating system reports: it counts what
#: the entries point at, not the allocator's own overhead. Leave room.
#:
#: At least 32768 bytes per shard, and the shard count comes from the machine.

# cache_bytes = 67108864

#: The shortest time to live an answer is stored with. A floor holds an answer
#: for longer than its owner asked for, which is this server overruling the
#: zone, so the default is none at all. An operator who wants the protection
#: sets it and knows they asked for it.
#:
#: Between 0 and 86400 seconds.

# minimum_ttl = 0

#: The longest. This stops a zone that publishes a week from pinning an answer
#: that has since changed, and it bounds how stale an entry can be after a
#: configuration change.
#:
#: Between 60 and 604800 seconds.

# maximum_ttl = 86400

#: How long a resolution failure is remembered, so an upstream outage does not
#: become a flood this server aims at itself: every client retries, and every
#: retry is an upstream query with its own timeout.
#:
#: Between 1 and 300 seconds, which is what RFC 9520 section 3.2 allows.

# failure_ttl = 60

#: }}}

#: Privacy {{{

#: Whether the query log stores the name that was asked for. Turning this off
#: stops new rows carrying it; the rows already written keep theirs until they
#: are redacted or age out.
#:
#: What is not written cannot leak, which is why this is decided when the row is
#: written rather than when it is read.

# store_names = true

#: How long a query log row is kept, in days. The oldest go first, and the log
#: also has a size it will not grow past, whichever limit is reached first.
#:
#: Between 1 and 3650 days.

# retention_days = 30

#: Whether the query log stores the address that asked. With this off, every
#: query still produces a row, so the totals stay right and only the machine is
#: removed.

# store_clients = true

#: }}}
"#;

const USERS: &str = r#"#: users.toml - who can use the management interface.
#:
#: Shared. Every node in a cluster knows the same people.
#:
#: This file has no settings of its own. It holds entries you name, so there is
#: nothing here to comment out at a default, and the prose below documents the
#: shape of one instead.

#: Users {{{
#:
#: Identities only. Nothing in this file proves an identity: a password verifier
#: and a token hash live in auth.sqlite, which stays on this machine and which
#: nothing reads but this server (ADR-012). That is what lets this file be an
#: ordinary one, in the generation history and readable by anybody who can read
#: the configuration directory.
#:
#: A first boot writes this file empty. The server then writes a one-time setup
#: token to the state root and prints it when it is started from a terminal, and
#: presenting that token once creates the first administrator (ADR-008).
#:
#: A user is a name, a role, and a display name that is optional:
#:
#:     [user.alice]
#:     role = "admin"
#:     display = "Alice"
#:
#: A name is lower case letters, digits, and - _ . so that one person cannot
#: become two accounts.
#:
#: There are three roles and there will not be a fourth:
#:
#:     admin      does anything, including changing who exists
#:     operator   changes the configuration, and not the users
#:     viewer     reads, including the query log, and changes nothing
#:
#: A role is required. There is no safe value to assume: assuming admin hands out
#: powers nobody wrote down, and assuming viewer gives somebody less than whoever
#: wrote the file meant.

#: }}}
"#;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Strip the leading `# ` from every setting line, so the file can be
    /// parsed as though every default were set. Parsing it as it ships would
    /// prove nothing, because as it ships it is entirely comments.
    fn uncomment(text: &str) -> String {
        text.lines()
            .filter(|line| !line.starts_with("#:"))
            .map(|line| line.strip_prefix("# ").unwrap_or(line))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every setting line has prose above it. A setting added without
    /// documentation fails here rather than being noticed by a reader in a
    /// year.
    #[test]
    fn every_setting_is_documented() {
        for file in ConfigFile::ALL {
            let lines: Vec<&str> = file.default_text().lines().collect();
            for (n, line) in lines.iter().enumerate() {
                if !is_setting(line) {
                    continue;
                }
                let documented = lines[..n]
                    .iter()
                    .rev()
                    .take_while(|above| above.trim().is_empty() || above.starts_with("#:"))
                    .any(|above| above.starts_with("#:"));
                assert!(
                    documented,
                    "{}: `{line}` has no prose above it",
                    file.name()
                );
            }
        }
    }

    /// A setting line is a commented one holding an assignment: `# name = ...`.
    fn is_setting(line: &str) -> bool {
        line.starts_with("# ") && !line.starts_with("#:") && line.contains('=')
    }

    /// A fresh file sets nothing, so an upgrade's improved default reaches
    /// anybody who did not override it.
    #[test]
    fn a_fresh_file_is_inert() {
        for file in ConfigFile::ALL {
            let parsed: toml::Table = toml::from_str(file.default_text())
                .unwrap_or_else(|e| panic!("{}: {e}", file.name()));
            assert!(
                parsed.is_empty(),
                "{} sets {} things as it ships",
                file.name(),
                parsed.len()
            );
        }
    }

    /// The written default is the default the code uses, setting by setting.
    ///
    /// This is the test the whole format depends on. The value in the comment
    /// and the value in the code are two statements of one thing, and a wrong
    /// comment is worse than no comment: somebody reads it, believes it, and
    /// tunes against a number the server never had.
    ///
    /// It checks both directions. Uncommenting the file and validating it must
    /// produce exactly `default()`, which catches a comment that disagrees.
    /// The key set of the file must equal the key set of the type, which
    /// catches a setting that exists in the code and is documented nowhere.
    #[test]
    fn every_written_default_is_the_default_the_code_uses() {
        use crate::{Node, Server, node, raw, server};

        // node.toml
        let text = uncomment(ConfigFile::Node.default_text());
        let written: raw::Node = toml::from_str(&text).expect("node.toml uncommented");
        assert_eq!(
            Node::validate(written, Path::new(node::FILE)).expect("node.toml is valid"),
            Node::default(),
            "a default written in node.toml is not the default the code uses"
        );
        assert_eq!(
            keys(&text),
            keys(&to_text(&raw::Node::from(&Node::default()))),
            "node.toml and the Node type do not name the same settings"
        );

        // server.toml
        let text = uncomment(ConfigFile::Server.default_text());
        let written: raw::Server = toml::from_str(&text).expect("server.toml uncommented");
        assert_eq!(
            Server::validate(written, Path::new(server::FILE)).expect("server.toml is valid"),
            Server::default(),
            "a default written in server.toml is not the default the code uses"
        );
        assert_eq!(
            keys(&text),
            keys(&to_text(&raw::Server::from(&Server::default()))),
            "server.toml and the Server type do not name the same settings"
        );

        // users.toml
        let text = uncomment(ConfigFile::Users.default_text());
        let written: raw::Users = toml::from_str(&text).expect("users.toml uncommented");
        let users = crate::Users::validate(written, Path::new(crate::users::FILE))
            .expect("users.toml is valid");
        assert!(
            users.is_empty(),
            "the default users.toml names somebody as it ships"
        );
        assert!(users.declared(), "it came from a file, so it says so");
        assert!(
            keys(&text).is_empty(),
            "the default users.toml names somebody"
        );

        // A tripwire, because the comparison above has one blind spot: a field
        // added to a raw type and left `None` in `From` never reaches the text,
        // so it matches a file that never documents it. Counting the settings
        // makes adding one a deliberate act. Update the numbers when you do.
        assert_eq!(keys(&uncomment(ConfigFile::Node.default_text())).len(), 4);
        assert_eq!(
            keys(&uncomment(ConfigFile::Server.default_text())).len(),
            12
        );
    }

    /// The settings a piece of TOML names, sorted, so two files can be compared
    /// without caring what order they were written in.
    fn keys(text: &str) -> Vec<String> {
        let table: toml::Table = toml::from_str(text).expect("valid TOML");
        let mut keys: Vec<String> = table.keys().cloned().collect();
        keys.sort();
        keys
    }

    fn to_text<T: serde::Serialize>(value: &T) -> String {
        toml::to_string(value).expect("the raw type serializes")
    }

    /// The prose above a setting states the range the code enforces.
    ///
    /// The value comparison above cannot see this. A range widened in the code
    /// and left alone in the prose, or the reverse, leaves a file that documents
    /// a value the server refuses. Somebody reads "between 0 and 999", writes
    /// 400, and the server will not start.
    ///
    /// The prose is written "Between LOW and HIGH", so both numbers are looked
    /// for in the paragraph above the setting. It is a text match on purpose:
    /// the file is documentation for a person, and this checks the person's
    /// numbers rather than a machine-readable copy of them.
    #[test]
    fn the_prose_states_the_range_the_code_enforces() {
        use crate::{Node, Server};

        let files = [
            (ConfigFile::Node, Node::DOCUMENTED_RANGES),
            (ConfigFile::Server, Server::DOCUMENTED_RANGES),
        ];

        for (file, ranges) in files {
            for (setting, low, high) in ranges {
                let prose = prose_above(file.default_text(), setting)
                    .unwrap_or_else(|| panic!("{}: {setting} has no prose", file.name()));
                assert!(
                    prose.contains(&low.to_string()),
                    "{}: the prose for {setting} never says its lowest value {low}\n{prose}",
                    file.name()
                );
                assert!(
                    prose.contains(&high.to_string()),
                    "{}: the prose for {setting} never says its highest value {high}\n{prose}",
                    file.name()
                );
            }
        }
    }

    /// The `#:` block above a setting, or `None` when the setting is not there.
    fn prose_above(text: &str, setting: &str) -> Option<String> {
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|line| is_setting(line) && line.starts_with(&format!("# {setting} =")))?;
        let block: Vec<&str> = lines[..at]
            .iter()
            .rev()
            .take_while(|above| above.trim().is_empty() || above.starts_with("#:"))
            .filter(|above| above.starts_with("#:"))
            .copied()
            .collect();
        Some(block.join(" "))
    }

    /// Uncommented, it is valid TOML. This is what catches a default value with
    /// a typo in it, which the inert test above cannot see.
    #[test]
    fn every_default_parses_when_uncommented() {
        for file in ConfigFile::ALL {
            let text = uncomment(file.default_text());
            let parsed: toml::Table = toml::from_str(&text)
                .unwrap_or_else(|e| panic!("{} uncommented: {e}\n{text}", file.name()));
            assert_eq!(
                !parsed.is_empty(),
                file.names_its_settings(),
                "{} disagrees with itself about whether it has settings",
                file.name()
            );
        }
    }

    /// Every fold is closed. An editor that folds on these markers shows the
    /// rest of the file inside the last section when one is left open.
    #[test]
    fn every_section_is_closed() {
        for file in ConfigFile::ALL {
            let text = file.default_text();
            let opened = text.matches("{{{").count();
            let closed = text.matches("}}}").count();
            assert_eq!(
                opened,
                closed,
                "{}: {opened} open, {closed} closed",
                file.name()
            );
            assert!(opened > 0, "{} has no sections", file.name());
        }
    }

    /// Two files cannot share a name, or the second would overwrite the first.
    #[test]
    fn the_names_are_distinct() {
        let mut names: Vec<&str> = ConfigFile::ALL.iter().map(|f| f.name()).collect();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), before);
    }
}
