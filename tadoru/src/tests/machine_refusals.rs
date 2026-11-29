//! Each stage of the checks of this machine refuses a revision with the variant of its cause, and
//! with its own words: the rules of `node.toml`, the trust store, the certificate files, the
//! devices and the binds. Each test drives the real `Reload` that the config manager calls, and
//! a break that gives one stage the variant of another fails the test of that stage.

use super::*;

/// The snapshot of revision 2 with `node` as the text of `node.toml` and `server` as that of
/// `server.toml`.
fn snapshot_of(node: &str, server: &str) -> config::Snapshot {
    let node: config::raw::Node = toml::from_str(node).unwrap();
    let server: config::raw::Server = toml::from_str(server).unwrap();
    config::Snapshot::new(
        2,
        config::Node::validate(node, std::path::Path::new("node.toml")).unwrap(),
        config::Server::validate(server, std::path::Path::new("server.toml")).unwrap(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// A runtime and a `Reload` over a config root in `dir`, as the tests of the preflight build them.
fn reload_in(dir: &tempfile::TempDir) -> (tokio::runtime::Runtime, Reload) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let reload = test_reload(&runtime, dir.path());
    (runtime, reload)
}

/// An outbound address that no machine holds is a refusal of `node.toml`. 192.0.2.1 is a
/// documentation address.
#[test]
fn an_outbound_address_this_machine_does_not_hold_is_a_refusal_of_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let (_runtime, reload) = reload_in(&dir);
    let listen = listeners::testing::free_address();
    let snapshot = snapshot_of(
        &format!("listen = [\"{listen}\"]\noutbound_addresses = [\"192.0.2.1\"]\n"),
        "",
    );
    match reload.check_for(&snapshot) {
        Err(config::MachineRefusal::Node(words)) => assert!(
            words.starts_with(
                "node.toml: outbound_addresses names 192.0.2.1, and this machine cannot send \
                 from it: "
            ),
            "{words}"
        ),
        other => panic!("not a refusal of the node: {:?}", other.map(drop)),
    }
}

/// An encrypted forwarder where the trust store gave no root is a refusal of the trust store.
#[test]
fn an_encrypted_forwarder_with_no_root_is_a_refusal_of_the_trust_store() {
    let dir = tempfile::tempdir().unwrap();
    let (_runtime, mut reload) = reload_in(&dir);
    reload.trust = trust_store::TrustStore::Empty {
        unparsed: 0,
        errors: Vec::new(),
    };
    let listen = listeners::testing::free_address();
    let snapshot = snapshot_of(
        &format!("listen = [\"{listen}\"]\n"),
        "forwarders = [\"tls://dns.quad9.net (9.9.9.9)\"]\n",
    );
    match reload.check_for(&snapshot) {
        Err(config::MachineRefusal::TrustStore(words)) => assert_eq!(
            words,
            "server.toml: forwarders[0] is encrypted, and the trust store of this machine holds \
             no certificate this build can use, so no certificate of a forwarder can be checked. \
             Certificates that did not parse: 0. Install the CA bundle of the system, such as the \
             ca-certificates package, and restart the server"
        ),
        other => panic!("not a refusal of the trust store: {:?}", other.map(drop)),
    }
}

/// A certificate file that is not there is a refusal of the certificate.
#[test]
fn a_missing_certificate_file_is_a_refusal_of_the_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let (_runtime, reload) = reload_in(&dir);
    let chain = dir.path().join("absent-chain.pem");
    let key = dir.path().join("absent-key.pem");
    let snapshot = snapshot_of(
        &node_naming(listeners::testing::free_address(), &chain, &key),
        "",
    );
    match reload.check_for(&snapshot) {
        Err(config::MachineRefusal::Certificate(words)) => {
            assert!(words.contains("absent-chain.pem"), "{words}");
        }
        other => panic!("not a refusal of the certificate: {:?}", other.map(drop)),
    }
}

/// A listen entry whose device does not exist is a refusal of the device. A device is a setting of
/// Linux alone, and `node.toml` refuses it elsewhere.
#[cfg(target_os = "linux")]
#[test]
fn a_device_that_does_not_exist_is_a_refusal_of_the_device() {
    let dir = tempfile::tempdir().unwrap();
    let (_runtime, reload) = reload_in(&dir);
    let listen = listeners::testing::free_address();
    let snapshot = snapshot_of(&format!("listen = [\"{listen}@tdr-absent0\"]\n"), "");
    match reload.check_for(&snapshot) {
        Err(config::MachineRefusal::Device(words)) => assert!(
            words.starts_with(&format!("cannot listen on {listen}@tdr-absent0 over UDP: ")),
            "{words}"
        ),
        other => panic!("not a refusal of the device: {:?}", other.map(drop)),
    }
}

/// A listen address that another socket holds passes the check, which binds nothing, and the
/// preflight refuses it as a bind.
#[test]
fn an_address_that_another_socket_holds_is_a_refusal_of_the_bind() {
    let dir = tempfile::tempdir().unwrap();
    let (_runtime, reload) = reload_in(&dir);
    let listen = listeners::testing::free_address();
    let _holder = std::net::TcpListener::bind(listen).unwrap();
    let snapshot = listeners::testing::listening_on(2, &[listen]);
    if let Err(refusal) = reload.check_for(&snapshot) {
        panic!("the check binds nothing, so it passes: {refusal:?}");
    }
    match reload.bind_for(&snapshot) {
        Err(config::MachineRefusal::Bind(words)) => {
            assert!(words.contains(&listen.to_string()), "{words}");
        }
        other => panic!("not a refusal of the bind: {other:?}"),
    }
}
