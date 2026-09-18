//! `clients.toml`: who is asking, by name.
//!
//! Shared. In a cluster every node runs the same copy, because a client is policy
//! rather than a fact about one machine. One selector is about a machine anyway,
//! which is `arrived_on`: it names an address this server listens on, and a rule
//! about that address applies on whichever node holds it. Phase 12 is where a
//! per-node override belongs.
//!
//! Entries rather than settings. Each `[[client]]` is a name and the selectors that
//! pick it out, and there is nothing else in the file.
//!
//! The file is optional. A state root written before this build has a generation
//! without it, and that generation still starts: no clients means every query is the
//! `default` client.
//!
//! What the checking is for: the table this builds answers "who asked" with one
//! client per query, and it can only do that where no two clients can match one
//! query at the same rank. So the refusals here are not taste. Each one names a
//! file where the lookup has two answers and no rule to pick one, and the message
//! names both clients.
//!
//! See `docs/04-blocking-and-first-deploy/05-client-identity.md`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use ariadne_core::{ClientId, ClientName, IpNet, Observed};

use crate::error::ConfigError;
use crate::raw;

/// The name of this file inside the config root.
pub const FILE: &str = "clients.toml";

/// How many clients one file may name.
///
/// A homelab names the machines it has an opinion about, which is tens of them. The
/// bound is what stops a file from asking every query to walk a table nobody meant
/// to write.
pub const MAX_CLIENTS: usize = 256;

/// How many selectors one client may name, across the three kinds.
///
/// A client is a machine or a link, and both are a handful of addresses. A file that
/// wants more per client wants more clients.
pub const MAX_SELECTORS: usize = 64;

/// The clients of one revision, ready to answer "who is this".
///
/// The fields are private and `validate` is the only way to make one, so a value of
/// this type holds one client per key in each table and a name for every id
/// (`06-rust-style.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clients {
    /// Exact addresses, which is the common case on a home network.
    exact: HashMap<IpAddr, ClientId>,
    /// Prefixes, longest first, so the first match is the most specific.
    subnets: Vec<(IpNet, ClientId)>,
    /// The listening addresses a client claims.
    arrived_on: HashMap<IpAddr, ClientId>,
    /// What each id means. `names[0]` is `default`, which is why an unmatched query
    /// has an answer.
    names: Vec<ClientName>,
}

impl Default for Clients {
    /// The `default` client alone.
    ///
    /// Not derived: a derived default has an empty `names`, and then the id every
    /// unmatched query gets means nothing.
    fn default() -> Self {
        Self {
            exact: HashMap::new(),
            subnets: Vec::new(),
            arrived_on: HashMap::new(),
            names: vec![ClientName::fallback()],
        }
    }
}

impl Clients {
    /// Who asked, or the `default` client.
    ///
    /// The order is fixed rather than by the order of the file: an exact address, the
    /// longest matching subnet, an `arrived_on` address, then `default`. Most
    /// specific first, and a file where moving two blocks changes the policy is a
    /// file nobody can review.
    ///
    /// The scan over subnets is a scan because they are sorted longest prefix first,
    /// so the first one that contains the address is the most specific one that
    /// does. A home network names tens of prefixes, which is a handful of
    /// comparisons and needs no tree.
    pub fn of(&self, observed: &Observed) -> ClientId {
        let client = observed.client.ip();
        if let Some(id) = self.exact.get(&client) {
            return *id;
        }
        if let Some((_, id)) = self.subnets.iter().find(|(net, _)| net.contains(client)) {
            return *id;
        }
        if let Some(id) = self.arrived_on.get(&observed.arrived_on.ip()) {
            return *id;
        }
        ClientId::FALLBACK
    }

    /// What one id means, or `None` for an id from another revision's table.
    ///
    /// `Option` rather than the `default` client, because an id that this table
    /// cannot name is a caller holding a number from somewhere else. Answering
    /// `default` writes a log row naming a client nobody asked about.
    pub fn name(&self, id: ClientId) -> Option<&ClientName> {
        self.names.get(id.index())
    }

    /// Every client, `default` first, in the order the ids number them.
    pub fn names(&self) -> &[ClientName] {
        &self.names
    }

    /// How many clients the file named, which is every name but `default`.
    pub fn declared(&self) -> usize {
        self.names.len().saturating_sub(1)
    }

    /// Read, parse and check the file.
    ///
    /// A file that is not there is the `default` client alone. The file is optional,
    /// and a generation from a build before it existed has to start.
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        // The size before the read, from the same bound the write path applies.
        match std::fs::metadata(path) {
            Ok(found) if found.len() > crate::MAX_FILE_BYTES => {
                return Err(ConfigError::invalid(
                    path,
                    "configuration",
                    format!(
                        "is {} bytes, and one configuration file holds {}",
                        found.len(),
                        crate::MAX_FILE_BYTES
                    ),
                ));
            }
            _ => {}
        }
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(ConfigError::unreadable(path, &error)),
        };
        Self::from_text(&text, path)
    }

    /// Parse and check text that is this file, without reading a file.
    pub fn from_text(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let raw: raw::Clients =
            toml::from_str(text).map_err(|error| ConfigError::unparsable(path, &error, text))?;
        Self::validate(raw, path)
    }

    /// Check every client, and build the table the query path reads.
    ///
    /// Nine refusals. The first six keep one client per key, which is what makes the
    /// order total: two clients naming one address, two naming subnets that are
    /// canonically equal, two naming one `arrived_on` address, one naming an address
    /// another names as a whole subnet, two with one name, and a client called
    /// `default`. The last two of those six are about the name rather than a selector,
    /// so no rank comes into them (found by review of the prose). The next two are a
    /// selector that cannot mean what it says: a `/0` subnet, which defeats every
    /// `arrived_on` selector and is what `default` already means, and a link-local
    /// IPv6 address, which names a different machine on every link. That covers a
    /// subnet which holds the whole of `fe80::/10` as well as one written inside it.
    /// The ninth is a client with no selector at all, which no query can ever be.
    pub fn validate(raw: raw::Clients, file: &Path) -> Result<Self, ConfigError> {
        let named = raw.client.unwrap_or_default();
        if named.len() > MAX_CLIENTS {
            return Err(ConfigError::invalid(
                file,
                "client",
                format!(
                    "names {} clients, and this server carries {MAX_CLIENTS}",
                    named.len()
                ),
            ));
        }

        let mut table = Self::default();
        // In file order, so a message about two clients names them the way the file
        // does.
        let mut wide: Vec<(IpNet, ClientId)> = Vec::new();

        for client in named {
            let text = client.name.unwrap_or_default();
            let name = ClientName::new(&text).map_err(|problem| {
                ConfigError::invalid(
                    file,
                    "name",
                    format!("{text} is not a client name: {problem}"),
                )
            })?;
            if name.is_fallback() {
                return Err(ConfigError::invalid(
                    file,
                    "name",
                    format!(
                        "names a client {name}, which is the name every query that matches no \
                         selector already has. Give this one a name of its own"
                    ),
                ));
            }
            if table.names.contains(&name) {
                return Err(ConfigError::invalid(
                    file,
                    "name",
                    format!("names the client {name} twice, and one name is one client"),
                ));
            }
            let id = ClientId::at(table.names.len()).ok_or_else(|| {
                ConfigError::invalid(
                    file,
                    "client",
                    format!("names more clients than one revision can number, at {name}"),
                )
            })?;
            // Named before its selectors are read, so a refusal about one of them can
            // say which client it is about. A version of this pushed the name after the
            // selectors, and then a client that named one address twice was refused
            // with `default` as the other client. Found by review.
            table.names.push(name.clone());

            let addresses = client.addresses.unwrap_or_default();
            let subnets = client.subnets.unwrap_or_default();
            let arrived_on = client.arrived_on.unwrap_or_default();
            let selectors = addresses.len() + subnets.len() + arrived_on.len();
            if selectors == 0 {
                return Err(ConfigError::invalid(
                    file,
                    "client",
                    format!(
                        "gives the client {name} no selector, so no query can ever be it. Name an \
                         address, a subnet or an arrived_on address"
                    ),
                ));
            }
            if selectors > MAX_SELECTORS {
                return Err(ConfigError::invalid(
                    file,
                    "client",
                    format!(
                        "gives the client {name} {selectors} selectors, and one client carries \
                         {MAX_SELECTORS}"
                    ),
                ));
            }

            for written in &addresses {
                let address = one_address(written, file, "addresses")?;
                if let Some(before) = table.exact.get(&address) {
                    return Err(names_it_twice(
                        file,
                        "addresses",
                        &table,
                        *before,
                        id,
                        format!("the address {written}"),
                    ));
                }
                table.exact.insert(address, id);
            }

            for written in &subnets {
                let net = IpNet::parse(written).ok_or_else(|| {
                    ConfigError::invalid(
                        file,
                        "subnets",
                        format!("{written} is not an address or a subnet"),
                    )
                })?;
                refuse_a_link_local(net.address(), written, file, "subnets")?;
                if net.prefix() == 0 {
                    return Err(ConfigError::invalid(
                        file,
                        "subnets",
                        format!(
                            "gives the client {name} the subnet {written}, which every address of \
                             its family is inside. That is what the default client already means, \
                             and it hides every arrived_on selector"
                        ),
                    ));
                }
                // A prefix wider than `fe80::/10` holds every link-local address without
                // being one, so checking the network address alone let `fe00::/8` in.
                // Found by review.
                if net.contains(IpAddr::V6(LINK_LOCAL)) {
                    return Err(ConfigError::invalid(
                        file,
                        "subnets",
                        format!(
                            "gives the client {name} the subnet {written}, which holds the whole \
                             of fe80::/10. A link-local address names a different machine on \
                             every link, so no rule is about one"
                        ),
                    ));
                }
                if let Some((_, before)) = table.subnets.iter().find(|(seen, _)| *seen == net) {
                    return Err(names_it_twice(
                        file,
                        "subnets",
                        &table,
                        *before,
                        id,
                        format!("the subnet {net}"),
                    ));
                }
                table.subnets.push((net, id));
                if net.is_one_address() {
                    wide.push((net, id));
                }
            }

            for written in &arrived_on {
                let address = one_address(written, file, "arrived_on")?;
                if let Some(before) = table.arrived_on.get(&address) {
                    return Err(names_it_twice(
                        file,
                        "arrived_on",
                        &table,
                        *before,
                        id,
                        format!("the listening address {written}"),
                    ));
                }
                table.arrived_on.insert(address, id);
            }
        }

        // A subnet that is one address, and an exact address that is the same one.
        // Those are two rules about one machine at two ranks, and the rank that wins
        // is an accident of which key the operator wrote. This pass is after the loop
        // because either can be written first.
        for (net, id) in wide {
            let Some(other) = table.exact.get(&net.address()) else {
                continue;
            };
            if *other == id {
                return Err(ConfigError::invalid(
                    file,
                    "subnets",
                    format!(
                        "gives the client {} both the address {} and the subnet {net}, which are \
                         one address written twice",
                        name_of(&table, id),
                        net.address()
                    ),
                ));
            }
            let other = *other;
            return Err(names_it_twice(
                file,
                "subnets",
                &table,
                other,
                id,
                format!("the address {}, once as a whole subnet", net.address()),
            ));
        }

        // Longest prefix first, so the first range that contains an address is the
        // most specific one that does. Stable, so two ranges of one width stay in the
        // order the file wrote them, which nothing depends on and a reader of a debug
        // print expects.
        table
            .subnets
            .sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix()));

        Ok(table)
    }
}

/// One address, of either family, and nothing else.
///
/// A subnet is refused here rather than read as a range: `addresses` and `subnets`
/// are two keys, and an operator who wrote a prefix under the wrong one gets told so
/// rather than getting what they meant.
fn one_address(written: &str, file: &Path, setting: &str) -> Result<IpAddr, ConfigError> {
    let address = written.parse::<IpAddr>().map_err(|_| {
        ConfigError::invalid(
            file,
            setting,
            format!("{written} is not an address. A subnet goes in `subnets`"),
        )
    })?;
    refuse_a_link_local(address, written, file, setting)?;
    Ok(address)
}

/// The first address of `fe80::/10`, which is where link-local space starts.
///
/// A subnet that holds this address holds the whole range, because every prefix
/// wider than `/10` that contains it contains all of it.
const LINK_LOCAL: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0);

/// Refuse a link-local IPv6 address, whichever selector names it.
///
/// It is ambiguous without a zone: `fe80::1` is a different machine on every link,
/// and this server compares the address a socket reported without one. So a policy
/// about it is a policy nobody can read.
///
/// IPv4 has no equivalent to refuse. `169.254.0.0/16` is link-local as well, and it
/// carries no zone anywhere, so an address in it names one machine the same way any
/// other IPv4 address does.
fn refuse_a_link_local(
    address: IpAddr,
    written: &str,
    file: &Path,
    setting: &str,
) -> Result<(), ConfigError> {
    let IpAddr::V6(six) = address else {
        return Ok(());
    };
    if six.segments()[0] & 0xffc0 != 0xfe80 {
        return Ok(());
    }
    Err(ConfigError::invalid(
        file,
        setting,
        format!(
            "{written} is a link-local address, which names a different machine on every link. \
             Name an address this server keeps"
        ),
    ))
}

/// The refusal for two clients naming one thing, with both of them in it.
///
/// Both names, because the operator has to find two blocks to fix one of them. A
/// message naming the second alone sends them looking for the first.
/// One client that names one selector twice is the same mistake with one block to
/// fix, so it reads as that rather than as a client colliding with itself.
fn names_it_twice(
    file: &Path,
    setting: &str,
    table: &Clients,
    before: ClientId,
    now: ClientId,
    what: String,
) -> ConfigError {
    if before == now {
        return ConfigError::invalid(
            file,
            setting,
            format!(
                "gives the client {} {what} twice, and one entry is enough",
                name_of(table, now)
            ),
        );
    }
    ConfigError::invalid(
        file,
        setting,
        format!(
            "gives {what} to the client {} and to the client {}, and one query is one client",
            name_of(table, before),
            name_of(table, now)
        ),
    )
}

/// What an id built in this file means, for a message.
///
/// Every id here came from `names`, so an absent one cannot happen. It reads as
/// `default` rather than panicking, because a refusal is not the place to lose a
/// message.
fn name_of(table: &Clients, id: ClientId) -> &str {
    table
        .names
        .get(id.index())
        .map_or(ClientName::FALLBACK, ClientName::as_str)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ariadne_core::Transport;

    fn checked(text: &str) -> Clients {
        Clients::from_text(text, Path::new("/etc/ariadne/clients.toml"))
            .unwrap_or_else(|error| panic!("{error}"))
    }

    fn refused(text: &str) -> String {
        Clients::from_text(text, Path::new("/etc/ariadne/clients.toml"))
            .expect_err("this file is refused")
            .to_string()
    }

    /// A query from one address, sent to one of this server's own addresses.
    ///
    /// The port is built rather than written into the text, because a v6 address
    /// and a port need brackets and a v4 one does not. Writing `"{address}:53"`
    /// read every v6 case here as no address at all.
    fn asked(client: &str, arrived_on: &str) -> Observed {
        let address =
            |text: &str, port| std::net::SocketAddr::new(text.parse().expect("an address"), port);
        Observed {
            client: address(client, 53535),
            arrived_on: address(arrived_on, 53),
            transport: Transport::Udp,
        }
    }

    /// What the table answers, as the name rather than the number, because the
    /// number is a place in a table this test does not write.
    fn who(table: &Clients, observed: &Observed) -> String {
        table
            .name(table.of(observed))
            .expect("an id from this table has a name")
            .to_string()
    }

    const THREE: &str = r#"
[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]

[[client]]
name = "guest-network"
subnets = ["192.168.20.0/24", "2001:db8:20::/64"]

[[client]]
name = "iot"
arrived_on = ["10.0.5.53"]
"#;

    #[test]
    fn each_selector_matches_what_it_says() {
        let table = checked(THREE);
        assert_eq!(
            who(&table, &asked("192.168.1.42", "10.0.0.53")),
            "kids-tablet"
        );
        assert_eq!(
            who(&table, &asked("192.168.20.7", "10.0.0.53")),
            "guest-network"
        );
        assert_eq!(
            who(&table, &asked("2001:db8:20::7", "10.0.0.53")),
            "guest-network"
        );
        assert_eq!(who(&table, &asked("10.9.9.9", "10.0.5.53")), "iot");
    }

    /// An exact address wins over a subnet that holds it, and a subnet wins over
    /// the listening address.
    #[test]
    fn the_order_is_exact_then_subnet_then_arrived_on() {
        let table = checked(
            r#"
[[client]]
name = "the-machine"
addresses = ["192.168.1.42"]

[[client]]
name = "the-link"
subnets = ["192.168.1.0/24"]

[[client]]
name = "the-listener"
arrived_on = ["10.0.5.53"]
"#,
        );
        assert_eq!(
            who(&table, &asked("192.168.1.42", "10.0.5.53")),
            "the-machine"
        );
        assert_eq!(who(&table, &asked("192.168.1.43", "10.0.5.53")), "the-link");
        assert_eq!(who(&table, &asked("10.1.1.1", "10.0.5.53")), "the-listener");
        assert_eq!(who(&table, &asked("10.1.1.1", "10.0.0.53")), "default");
    }

    #[test]
    fn the_longest_prefix_wins_whichever_order_the_file_names_them() {
        let wide_first = checked(
            r#"
[[client]]
name = "wide"
subnets = ["10.0.0.0/24"]

[[client]]
name = "narrow"
subnets = ["10.0.0.16/28"]
"#,
        );
        let narrow_first = checked(
            r#"
[[client]]
name = "narrow"
subnets = ["10.0.0.16/28"]

[[client]]
name = "wide"
subnets = ["10.0.0.0/24"]
"#,
        );
        for table in [&wide_first, &narrow_first] {
            assert_eq!(who(table, &asked("10.0.0.17", "10.0.5.53")), "narrow");
            assert_eq!(who(table, &asked("10.0.0.99", "10.0.5.53")), "wide");
        }
    }

    /// Two revisions with the blocks swapped answer the same client for the same
    /// query. This is the property the fixed order is for.
    #[test]
    fn the_order_of_the_file_changes_nothing() {
        let one = checked(THREE);
        let other = checked(
            r#"
[[client]]
name = "iot"
arrived_on = ["10.0.5.53"]

[[client]]
name = "guest-network"
subnets = ["192.168.20.0/24", "2001:db8:20::/64"]

[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]
"#,
        );
        for query in [
            asked("192.168.1.42", "10.0.5.53"),
            asked("192.168.20.7", "10.0.5.53"),
            asked("10.9.9.9", "10.0.5.53"),
            asked("10.9.9.9", "10.0.0.53"),
        ] {
            assert_eq!(who(&one, &query), who(&other, &query), "{query:?}");
        }
    }

    /// Every unmatched query is the `default` client, including one from a family
    /// the file never mentions.
    #[test]
    fn an_unmatched_query_is_the_default_client() {
        let table = checked(THREE);
        assert_eq!(
            table.of(&asked("203.0.113.7", "10.0.0.53")),
            ClientId::FALLBACK
        );
        assert_eq!(
            who(&table, &asked("2001:db8:99::1", "10.0.0.53")),
            "default",
            "a v6 client where the file names one v6 prefix and it is not this one"
        );
        assert_eq!(table.declared(), 3);
    }

    /// A file that is not there, and a file with no client in it, are both the
    /// `default` client alone.
    #[test]
    fn no_clients_is_the_default_client_alone() {
        let empty = checked("");
        assert_eq!(empty, Clients::default());
        assert_eq!(empty.declared(), 0);
        assert_eq!(
            empty.name(ClientId::FALLBACK).map(ClientName::as_str),
            Some("default")
        );
        assert_eq!(
            empty.of(&asked("192.168.1.42", "10.0.5.53")),
            ClientId::FALLBACK
        );

        let dir = tempfile::tempdir().unwrap();
        let missing =
            Clients::read(&dir.path().join(FILE)).expect("an absent file is not an error");
        assert_eq!(missing, Clients::default());
    }

    /// An IPv6 privacy address changes every day and keeps its prefix, so the
    /// `/64` is what catches the same link tomorrow. It is the link rather than
    /// the device, which is why both addresses land on one client.
    #[test]
    fn two_addresses_from_one_prefix_are_one_client() {
        let table = checked(
            r#"
[[client]]
name = "guest-network"
subnets = ["2001:db8:20::/64"]
"#,
        );
        assert_eq!(
            who(&table, &asked("2001:db8:20::dead:beef", "10.0.5.53")),
            "guest-network"
        );
        assert_eq!(
            who(&table, &asked("2001:db8:20::1234:5678", "10.0.5.53")),
            "guest-network"
        );
    }

    /// An id from another revision's table names nothing, rather than reading as
    /// the `default` client.
    #[test]
    fn an_id_this_table_cannot_name_is_none() {
        let table = checked(THREE);
        assert_eq!(
            table.name(ClientId::at(3).unwrap()).map(ClientName::as_str),
            Some("iot")
        );
        assert_eq!(table.name(ClientId::at(4).unwrap()), None);
    }

    #[test]
    fn two_clients_naming_one_address_is_refused_and_names_both() {
        let said = refused(
            r#"
[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]

[[client]]
name = "the-television"
addresses = ["192.168.1.42"]
"#,
        );
        assert!(said.contains("kids-tablet"), "{said}");
        assert!(said.contains("the-television"), "{said}");
        assert!(said.contains("192.168.1.42"), "{said}");
    }

    /// Canonically equal rather than equal as text. `IpNet` refuses an address
    /// with a bit outside its prefix, so two readable spellings of one range are
    /// already one value.
    #[test]
    fn two_clients_naming_one_subnet_is_refused_and_names_both() {
        let said = refused(
            r#"
[[client]]
name = "guest-network"
subnets = ["192.168.20.0/24"]

[[client]]
name = "the-office"
subnets = ["192.168.20.0/24"]
"#,
        );
        assert!(said.contains("guest-network"), "{said}");
        assert!(said.contains("the-office"), "{said}");

        // Named so that the message cannot pass the test with its own words: every
        // collision message holds "one query is one client", so a client called `one`
        // proved nothing. Found by review.
        let bare = refused(
            r#"
[[client]]
name = "printer"
subnets = ["10.0.0.1"]

[[client]]
name = "scanner"
subnets = ["10.0.0.1/32"]
"#,
        );
        assert!(bare.contains("client printer"), "{bare}");
        assert!(bare.contains("client scanner"), "{bare}");
    }

    #[test]
    fn two_clients_naming_one_arrived_on_address_is_refused_and_names_both() {
        let said = refused(
            r#"
[[client]]
name = "iot"
arrived_on = ["10.0.5.53"]

[[client]]
name = "cameras"
arrived_on = ["10.0.5.53"]
"#,
        );
        assert!(said.contains("iot"), "{said}");
        assert!(said.contains("cameras"), "{said}");
        assert!(said.contains("10.0.5.53"), "{said}");
    }

    /// `10.0.0.1` and `10.0.0.1/32` are one address written twice. Both orders,
    /// because the check that catches one order and not the other is the version
    /// this test exists to refuse.
    #[test]
    fn an_address_that_is_also_a_whole_subnet_is_refused_and_names_both() {
        let subnet_second = refused(
            r#"
[[client]]
name = "the-machine"
addresses = ["10.0.0.1"]

[[client]]
name = "the-range"
subnets = ["10.0.0.1/32"]
"#,
        );
        assert!(subnet_second.contains("the-machine"), "{subnet_second}");
        assert!(subnet_second.contains("the-range"), "{subnet_second}");

        let subnet_first = refused(
            r#"
[[client]]
name = "the-range"
subnets = ["10.0.0.1/32"]

[[client]]
name = "the-machine"
addresses = ["10.0.0.1"]
"#,
        );
        assert!(subnet_first.contains("the-machine"), "{subnet_first}");
        assert!(subnet_first.contains("the-range"), "{subnet_first}");

        // One client naming it both ways is the same ambiguity with one name in it.
        let itself = refused(
            r#"
[[client]]
name = "the-machine"
addresses = ["10.0.0.1"]
subnets = ["10.0.0.1/32"]
"#,
        );
        assert!(itself.contains("the-machine"), "{itself}");
        assert!(itself.contains("written twice"), "{itself}");
    }

    #[test]
    fn one_name_twice_is_refused() {
        let said = refused(
            r#"
[[client]]
name = "kids-tablet"
addresses = ["192.168.1.42"]

[[client]]
name = "kids-tablet"
addresses = ["192.168.1.43"]
"#,
        );
        assert!(said.contains("kids-tablet"), "{said}");
        assert!(said.contains("twice"), "{said}");
    }

    #[test]
    fn a_client_called_default_is_refused() {
        let said = refused(
            r#"
[[client]]
name = "default"
addresses = ["192.168.1.42"]
"#,
        );
        assert!(said.contains("default"), "{said}");
        assert!(said.contains("a name of its own"), "{said}");
    }

    /// A `/0` matches every address of its family, so it hides every `arrived_on`
    /// selector, and "every client" is what `default` already means.
    #[test]
    fn a_zero_prefix_subnet_is_refused() {
        for text in [
            "[[client]]\nname = \"everybody\"\nsubnets = [\"0.0.0.0/0\"]\n",
            "[[client]]\nname = \"everybody\"\nsubnets = [\"::/0\"]\n",
        ] {
            let said = refused(text);
            assert!(said.contains("everybody"), "{said}");
            assert!(said.contains("default client"), "{said}");
        }
    }

    /// A link-local address is ambiguous without a zone, and this server compares
    /// the address without one. Every selector refuses it, because the reason is
    /// the same in all three.
    #[test]
    fn a_link_local_address_is_refused_in_every_selector() {
        for (setting, text) in [
            ("arrived_on", "arrived_on = [\"fe80::1\"]"),
            ("addresses", "addresses = [\"fe80::1\"]"),
            ("subnets", "subnets = [\"fe80::/64\"]"),
        ] {
            let said = refused(&format!("[[client]]\nname = \"local\"\n{text}\n"));
            assert!(said.contains("link-local"), "{setting}: {said}");
            assert!(said.contains(setting), "{setting}: {said}");
        }

        // An IPv4 link-local address has no zone anywhere, so it names one machine
        // the way any other address does.
        let fine = checked("[[client]]\nname = \"local\"\naddresses = [\"169.254.1.1\"]\n");
        assert_eq!(who(&fine, &asked("169.254.1.1", "10.0.5.53")), "local");
    }

    /// A prefix wider than `fe80::/10` holds every link-local address while its own
    /// network address is not one. The version that checked the network address
    /// alone accepted `fe00::/8` and then matched `fe80::1` with it.
    #[test]
    fn a_subnet_that_holds_the_link_local_range_is_refused() {
        for wide in ["fe00::/8", "fe00::/7", "fc00::/6"] {
            let said = refused(&format!(
                "[[client]]\nname = \"wide\"\nsubnets = [\"{wide}\"]\n"
            ));
            assert!(said.contains("fe80::/10"), "{wide}: {said}");
            assert!(said.contains("client wide"), "{wide}: {said}");
        }

        // A unique local prefix holds no link-local address, so it stays a subnet an
        // operator can name.
        let fine = checked("[[client]]\nname = \"inside\"\nsubnets = [\"fd00::/8\"]\n");
        assert_eq!(who(&fine, &asked("fd00::1", "10.0.5.53")), "inside");
    }

    /// One client that names one selector twice is one block to fix, and the message
    /// says so. A version of this named the other client `default`, because the name
    /// of the client being read was not in the table yet.
    #[test]
    fn one_client_naming_one_selector_twice_is_refused_and_names_it_once() {
        for text in [
            "addresses = [\"10.0.0.1\", \"10.0.0.1\"]",
            "subnets = [\"10.0.0.0/24\", \"10.0.0.0/24\"]",
            "arrived_on = [\"10.0.5.53\", \"10.0.5.53\"]",
        ] {
            let said = refused(&format!("[[client]]\nname = \"iot\"\n{text}\n"));
            assert!(said.contains("the client iot"), "{text}: {said}");
            assert!(said.contains("twice"), "{text}: {said}");
            assert!(!said.contains("default"), "{text}: {said}");
        }
    }

    /// A client with no selector can never match, so the file says something it
    /// cannot mean.
    #[test]
    fn a_client_with_no_selector_is_refused() {
        let said = refused("[[client]]\nname = \"nobody\"\n");
        assert!(said.contains("nobody"), "{said}");
        assert!(said.contains("no selector"), "{said}");
    }

    #[test]
    fn a_name_that_is_not_a_name_is_refused_and_says_why() {
        let said = refused("[[client]]\nname = \"Kids Tablet\"\naddresses = [\"10.0.0.1\"]\n");
        assert!(said.contains("Kids Tablet"), "{said}");
        assert!(said.contains("lower case"), "{said}");
    }

    /// A prefix under `addresses` is a key mistake rather than a range, and the
    /// message says which key it belongs under.
    #[test]
    fn a_subnet_under_addresses_is_refused() {
        let said = refused("[[client]]\nname = \"one\"\naddresses = [\"10.0.0.0/24\"]\n");
        assert!(said.contains("subnets"), "{said}");
    }

    #[test]
    fn a_key_this_build_does_not_know_is_refused() {
        let said = refused("[[client]]\nname = \"one\"\nmac = [\"00:11:22:33:44:55\"]\n");
        assert!(said.contains("mac"), "{said}");
    }

    #[test]
    fn the_counts_are_bounded_and_the_refusal_says_the_limit() {
        let mut text = String::new();
        for at in 0..=MAX_CLIENTS {
            text.push_str(&format!(
                "[[client]]\nname = \"c{at}\"\naddresses = [\"10.1.{}.{}\"]\n",
                at / 256,
                at % 256
            ));
        }
        let said = refused(&text);
        assert!(said.contains(&MAX_CLIENTS.to_string()), "{said}");

        let mut one = String::from("[[client]]\nname = \"many\"\naddresses = [\n");
        for at in 0..=MAX_SELECTORS {
            one.push_str(&format!("  \"10.2.{}.{}\",\n", at / 256, at % 256));
        }
        one.push_str("]\n");
        let said = refused(&one);
        assert!(said.contains(&MAX_SELECTORS.to_string()), "{said}");
        assert!(said.contains("many"), "{said}");
    }

    /// The three selectors of one client, which is the ordinary case and not a
    /// collision: nothing here matches one query at one rank.
    #[test]
    fn one_client_can_name_all_three_kinds() {
        let table = checked(
            r#"
[[client]]
name = "the-office"
addresses = ["192.168.5.10"]
subnets = ["192.168.6.0/24"]
arrived_on = ["10.0.6.53"]
"#,
        );
        assert_eq!(
            who(&table, &asked("192.168.5.10", "10.0.0.53")),
            "the-office"
        );
        assert_eq!(
            who(&table, &asked("192.168.6.9", "10.0.0.53")),
            "the-office"
        );
        assert_eq!(
            who(&table, &asked("203.0.113.1", "10.0.6.53")),
            "the-office"
        );
    }
}
