//! The rules that every stub read from any text holds, shared by the fuzz target `zone_read` and
//! the replay of its regressions in `tests/regressions.rs`, so the two check the same thing. Each
//! includes this file by its path, and neither crate exports it.

use std::collections::HashSet;

use dns_proto::Name;
use zone::{StubServer, StubServers};

/// Hold the static stub reader to its rules on the text of `records.zone`, as `config` reads a
/// static stub: the servers or a refusal, never a panic. `named` says where the text came from.
pub fn stub_holds(apex: &Name<'_>, text: &str, named: &str) {
    let stub = match StubServers::read(apex, text) {
        Ok(stub) => stub,
        Err(error) => {
            assert!(
                error.line().is_none_or(|line| line > 0),
                "{named}: line 0: {error}"
            );
            assert!(!error.to_string().is_empty() && !error.without_line().is_empty());
            return;
        }
    };
    let servers = stub.servers();
    assert!(
        (1..=8).contains(&servers.len()),
        "{named}: {} servers",
        servers.len()
    );
    let mut names = HashSet::new();
    for server in servers {
        assert!(server.addresses().len() <= 8, "{named}");
        // A master file holds no name outside its zone, so an address is of a server inside it.
        assert!(
            server.addresses().is_empty() || server.name().is_subdomain_of(apex),
            "{named}: an address of a server outside the zone: {server:?}"
        );
        assert!(
            !zone::under_localhost(server.name()),
            "{named}: a server under localhost: {server:?}"
        );
        assert!(
            names.insert(server.name().wire().to_ascii_lowercase()),
            "{named}: a server twice: {server:?}"
        );
    }
    let reachable = |server: &&StubServer| {
        !server.addresses().is_empty() || !server.name().is_subdomain_of(apex)
    };
    assert!(
        servers.iter().any(|server| reachable(&server)),
        "{named}: no server to ask"
    );
    assert_eq!(
        stub.warnings().len(),
        servers.iter().filter(|server| !reachable(server)).count(),
        "{named}"
    );
}
