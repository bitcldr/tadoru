//! The door of the API over the client identity shares the one handle of the process with the make
//! of a revision: an open through the door is an open of that handle, and a make of a revision is
//! what the door then reads.

use std::time::{Duration, Instant};

use api::transfer_identity::TransferIdentityLook;
use front::transfer_identity::{IdentityState, TransferIdentity};

use super::*;

/// The snapshot of revision 2 with the encrypted secondary `corp`, which shows the client
/// identity.
fn showing() -> settings::Snapshot {
    let text = format!(
        "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.53\"]\n\
         primary_pins = [\"{}\"]\nprimary_client_certificate = true\n",
        dns_proto::KeyPin::new([1; 32])
    );
    let raw: settings::raw::Zone = toml::from_str(&text).unwrap();
    let meta = settings::zones::validate_meta(&raw, std::path::Path::new("zone.toml")).unwrap();
    let settings::zones::ZoneKind::Secondary(secondary) = meta.kind() else {
        panic!("a secondary");
    };
    let copies: settings::zones::EncryptedSecondaries = [(
        zone::ZoneId::new("corp").unwrap(),
        secondary.channel().encrypted().unwrap().clone(),
    )]
    .into_iter()
    .collect();
    let node: settings::raw::Node = toml::from_str("").unwrap();
    settings::Snapshot::new(
        tadoru_core::Revision::new(2),
        settings::Node::validate(node, std::path::Path::new("node.toml")).unwrap(),
        settings::Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )
    .with_encrypted_secondaries(Arc::new(copies))
}

/// `ClientIdentity::door` opens the handle of the identity: its count of opens is 1 after an open
/// through the door, and the make of a revision that shows the identity then makes the identity
/// that the door reads, with the same pin, and no second open. Control: before the make, the door
/// reads no identity. Break: a door over a handle of its own (`TransferIdentity::unopened`).
#[test]
fn the_door_and_prepare_share_one_handle() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let gate = clock::gate(Duration::ZERO);
    let handle = TransferIdentity::unopened(dir.path(), &gate);
    let identity = client_identity::ClientIdentity::with_handle(
        handle.clone(),
        dir.path(),
        runtime.handle().clone(),
    );
    let door = identity.door();
    assert_eq!(handle.opens(), 0);
    let opened = door.opened(Instant::now() + Duration::from_secs(30));
    assert_eq!(opened, Ok(TransferIdentityLook::Absent));
    assert_eq!(handle.opens(), 1, "the door opened another handle");
    identity.prepare(&showing(), || {}).unwrap();
    let IdentityState::Ready(made) = handle.state() else {
        panic!("the revision made no identity: {:?}", handle.state());
    };
    let TransferIdentityLook::Ready(facts) = door.known() else {
        panic!("the door reads no identity: {:?}", door.known());
    };
    assert_eq!(facts.fingerprints, made.fingerprints);
    assert_eq!(facts.certificate, made.certificate);
    assert_eq!(handle.opens(), 1, "the make opened the store again");
}
