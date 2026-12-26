//! Each stage of the checks of this machine refuses a revision with the variant of its cause, and
//! with its own words: the rules of `node.toml`, the trust store, the certificate files, the
//! devices and the binds. Each test drives the real `Reload` that the config manager calls, and
//! a break that gives one stage the variant of another fails the test of that stage.
//!
//! A refusal of a certificate file, of a device or of a bind names `node.toml` and its setting in
//! the refusal of the change: the list of the entry, or the setting of the file. The tests of that
//! drive a config manager with the hooks of the binary, as a save and a dry run run them.

use super::*;

/// The snapshot of revision 2 with `node` as the text of `node.toml` and `server` as that of
/// `server.toml`.
fn snapshot_of(node: &str, server: &str) -> settings::Snapshot {
    let node: settings::raw::Node = toml::from_str(node).unwrap();
    let server: settings::raw::Server = toml::from_str(server).unwrap();
    settings::Snapshot::new(
        Revision::new(2),
        settings::Node::validate(node, std::path::Path::new("node.toml")).unwrap(),
        settings::Server::validate(server, std::path::Path::new("server.toml")).unwrap(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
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

/// An encrypted primary that names no pin, where the trust store gave no root, is a refusal of the
/// trust store in the check half, which a dry run runs too. A zone with pins passes. Break: the
/// check half drops the encrypted zones of the snapshot.
#[test]
fn an_unpinned_encrypted_primary_with_no_root_is_a_refusal_of_the_trust_store() {
    let dir = tempfile::tempdir().unwrap();
    let (_runtime, mut reload) = reload_in(&dir);
    reload.trust = trust_store::TrustStore::Empty {
        unparsed: 0,
        errors: Vec::new(),
    };
    let snapshot = |copies| {
        let listen = listeners::testing::free_address();
        snapshot_of(&format!("listen = [\"{listen}\"]\n"), "")
            .with_encrypted_secondaries(std::sync::Arc::new(copies))
    };
    match reload.check_for(&snapshot(trust_store::tests::copies(&[("corp", "")]))) {
        Err(config::MachineRefusal::TrustStore(words)) => assert!(
            words.starts_with(
                "zones/corp/zone.toml: primaries[0] is encrypted and names no pin, and the trust \
                 store of this machine holds no certificate this build can use"
            ),
            "{words}"
        ),
        other => panic!("not a refusal of the trust store: {:?}", other.map(drop)),
    }
    let pinned = format!("primary_pins = [\"{}\"]\n", dns_proto::KeyPin::new([1; 32]));
    let control = snapshot(trust_store::tests::copies(&[("corp", &pinned)]));
    reload.check_for(&control).map(drop).unwrap();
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
        Err(config::MachineRefusal::Certificate(refused)) => {
            assert!(refused.words().contains("absent-chain.pem"), "{refused}");
            assert_eq!(refused.setting(), "tls_certificate_file");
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
        Err(config::MachineRefusal::Device(refused)) => assert!(
            refused
                .words()
                .starts_with(&format!("cannot listen on {listen}@tdr-absent0 over UDP: ")),
            "{refused}"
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
        Err(config::MachineRefusal::Bind(refused)) => {
            assert!(refused.words().contains(&listen.to_string()), "{refused}");
        }
        other => panic!("not a refusal of the bind: {other:?}"),
    }
}

/// A config manager over a config root in `dir`, whose `node.toml` listens on a free address alone,
/// with the hooks of the binary, and that address.
fn hooked_in(
    runtime: &tokio::runtime::Runtime,
    dir: &tempfile::TempDir,
) -> (Arc<Reload>, config::ConfigManager, Roots, SocketAddr) {
    let first = listeners::testing::free_address();
    let roots = roots_with(dir.path(), &format!("listen = [\"{first}\"]\n"));
    let reload = Arc::new(test_reload(runtime, &roots.config.path));
    let manager = with_hooks(config::ConfigManager::open(&roots).unwrap(), &reload);
    manager.adopt(UnixSeconds::new(100)).unwrap();
    (reload, manager, roots, first)
}

/// The change that writes `content` to the file `path`.
fn writing(id: &str, path: &str, content: String) -> config::Command {
    config::Command {
        id: config::CommandId::new(id).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::ReplaceFile {
            path: std::path::PathBuf::from(path),
            content,
        },
    }
}

/// The refusal of the configuration in `answer`.
fn invalid_of<T: std::fmt::Debug>(
    answer: Result<T, config::CommandError>,
) -> settings::ConfigError {
    match answer {
        Err(config::CommandError::Invalid(invalid)) => invalid,
        other => panic!("not a refusal of the configuration: {other:?}"),
    }
}

/// The dry run and the save of `change` both refuse it, each with `node.toml` under the config
/// root as its file and `setting` as its setting, and the same words.
fn refused_on(
    manager: &config::ConfigManager,
    roots: &Roots,
    change: &config::Command,
    setting: &str,
) -> String {
    let checked = invalid_of(manager.check(change, true, UnixSeconds::new(200)).outcome);
    let saved = invalid_of(manager.submit(change.clone(), UnixSeconds::new(200)));
    for invalid in [&checked, &saved] {
        assert_eq!(
            invalid.file,
            roots.config.path.join("node.toml"),
            "{invalid}"
        );
        assert_eq!(invalid.setting.as_deref(), Some(setting), "{invalid}");
    }
    assert_eq!(checked.problem, saved.problem);
    saved.problem
}

/// A listen entry on a device that does not exist is refused at the probe, and the refusal names
/// `node.toml` and `listen`. Break: give the probe of `probe_devices` the setting `tls_listen`.
#[cfg(target_os = "linux")]
#[test]
fn a_listen_entry_on_a_device_that_does_not_exist_names_listen() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (_reload, manager, roots, first) = hooked_in(&runtime, &dir);
    let absent = listeners::testing::free_address();
    let change = writing(
        "device",
        "node.toml",
        format!("listen = [\"{first}\", \"{absent}@tdr-absent0\"]\n"),
    );
    let words = refused_on(&manager, &roots, &change, "listen");
    assert!(
        words.starts_with(&format!("cannot listen on {absent}@tdr-absent0 over UDP: ")),
        "{words}"
    );
}

/// A `tls_listen` entry whose port another socket holds passes the dry run, which binds nothing,
/// and the save refuses it at the bind with `node.toml` and `tls_listen`. Break: give the bind of
/// `tls_listen` the setting `listen`.
#[test]
fn a_tls_listen_entry_whose_port_is_taken_names_tls_listen() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (_reload, manager, roots, first) = hooked_in(&runtime, &dir);
    let fixture = certificates::testing::fixture;
    let chain = certificates::testing::placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644);
    let key = certificates::testing::placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);
    let taken = listeners::testing::free_address();
    let _holder = std::net::TcpListener::bind(taken).unwrap();
    let change = writing(
        "taken",
        "node.toml",
        format!(
            "{}tls_listen = [\"{taken}\"]\n",
            node_naming(first, &chain, &key)
        ),
    );
    let checked = manager.check(&change, true, UnixSeconds::new(200)).outcome;
    assert!(
        matches!(checked, Ok(config::CheckedChange::Passed { .. })),
        "{checked:?}"
    );
    let invalid = invalid_of(manager.submit(change, UnixSeconds::new(200)));
    assert_eq!(
        invalid.file,
        roots.config.path.join("node.toml"),
        "{invalid}"
    );
    assert_eq!(invalid.setting.as_deref(), Some("tls_listen"), "{invalid}");
    assert!(
        invalid
            .problem
            .starts_with(&format!("cannot listen on {taken} over TLS: ")),
        "{invalid}"
    );
}

/// A PKCS #12 file that the password does not open is refused with `node.toml` and
/// `tls_pkcs12_file`. The file of the fixture takes the password `secret`, and no password is set.
/// Break: give `Pkcs12Unopened` the setting `tls_certificate_file` in `Refusal::setting`.
#[test]
fn a_pkcs12_file_with_a_wrong_password_names_tls_pkcs12_file() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (_reload, manager, roots, first) = hooked_in(&runtime, &dir);
    let file = certificates::testing::placed(
        dir.path(),
        "server.p12",
        &certificates::testing::fixture("p256.p12"),
        0o600,
    );
    let change = writing(
        "pkcs12",
        "node.toml",
        format!(
            "listen = [\"{first}\"]\ntls_pkcs12_file = {:?}\n",
            file.display().to_string()
        ),
    );
    let words = refused_on(&manager, &roots, &change, "tls_pkcs12_file");
    assert!(
        words.contains("server.p12, which does not open: the password does not open the file"),
        "{words}"
    );
}

/// A PEM key that does not read names `node.toml` and `tls_private_key_file`: a key file that is
/// not there, and one that holds no key. Break: give `NoKey` the setting `tls_certificate_file` in
/// `Refusal::setting`.
#[test]
fn a_pem_key_that_does_not_read_names_tls_private_key_file() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (_reload, manager, roots, first) = hooked_in(&runtime, &dir);
    let chain = certificates::testing::placed(
        dir.path(),
        "chain.pem",
        &certificates::testing::fixture("p256.crt"),
        0o644,
    );
    let absent = dir.path().join("absent-key.pem");
    let empty = certificates::testing::placed(dir.path(), "empty-key.pem", b"", 0o600);
    for (id, key, says) in [
        ("absent", &absent, "absent-key.pem, which does not open"),
        ("empty", &empty, "empty-key.pem, which holds no private key"),
    ] {
        let change = writing(id, "node.toml", node_naming(first, &chain, key));
        let words = refused_on(&manager, &roots, &change, "tls_private_key_file");
        assert!(words.contains(says), "{words}");
    }
}

/// A forwarder that points back at this server is a rule of the node across the files, so it
/// still names the config root and `configuration`. Break: name `node.toml` for every refusal of
/// the machine in `hook_refusal`.
#[test]
fn a_forwarder_that_points_back_at_this_server_still_names_configuration() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (_reload, manager, roots, first) = hooked_in(&runtime, &dir);
    let change = writing(
        "loop",
        "server.toml",
        format!("[[forward]]\nsuffix = \"home.lan\"\nto = [\"{first}\"]\n"),
    );
    let checked = invalid_of(manager.check(&change, true, UnixSeconds::new(200)).outcome);
    let saved = invalid_of(manager.submit(change, UnixSeconds::new(200)));
    for invalid in [&checked, &saved] {
        assert_eq!(invalid.file, roots.config.path, "{invalid}");
        assert_eq!(
            invalid.setting.as_deref(),
            Some("configuration"),
            "{invalid}"
        );
        assert!(invalid.problem.contains("home.lan"), "{invalid}");
    }
}
