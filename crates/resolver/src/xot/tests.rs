//! The tests of the TLS of a zone and of a link to an encrypted primary, against fake primaries on
//! loopback.

use std::sync::Arc;
use std::time::Duration;

use dns_proto::KeyPin;
use tadoru_core::EncryptedPrimary;
use tokio::time::Instant;

use super::{Link, LinkFailed, PrimaryPolicy, SharedGate, XotClients, ZoneTls};
use crate::UpstreamClient;
use crate::testing::xot as fake;
use crate::testing::xot_quic as quic_fake;
use fake::Fake;

mod clear_text;
mod close;
mod exchange;
mod fence;
mod gate;
mod identity;
mod late;
mod quic;
mod quic_faults;
// The fake signs with the fixture of `tadoru-core`, which a release build lacks.
#[cfg(debug_assertions)]
mod signed;
mod trust;
mod waits;
mod words;

/// The deadline of a link in a test.
const UNTIL: Duration = Duration::from_secs(30);

/// The name that the certificates of the tests hold.
const NAME: &str = "ns1.lab.test";

/// The entry `tls://NAME:PORT (127.0.0.1)` of `fake`, by the name `name`.
fn by_name(name: &str, fake: &Fake) -> EncryptedPrimary {
    EncryptedPrimary::parse(&format!("tls://{name}:{} (127.0.0.1)", fake.address.port()))
        .expect("an entry")
}

/// The entry `tls://127.0.0.1:PORT` of `fake`, by its address.
fn by_address(fake: &Fake) -> EncryptedPrimary {
    EncryptedPrimary::parse(&format!("tls://127.0.0.1:{}", fake.address.port())).expect("an entry")
}

/// A gate that always holds.
fn open() -> SharedGate {
    Arc::new(|| true)
}

/// The policy of one entry, with `pins`, that shows a certificate where `shows` says so.
fn zone_policy(entry: &EncryptedPrimary, pins: &[KeyPin], shows: bool) -> PrimaryPolicy {
    PrimaryPolicy::new(vec![entry.clone()], pins.to_vec(), shows)
}

/// A link of the client to `entry` under `policy` and the TLS of `zone`.
async fn link<'g>(
    clients: &XotClients,
    zone: &mut ZoneTls,
    policy: &PrimaryPolicy,
    entry: &EncryptedPrimary,
    gate: &'g SharedGate,
) -> Result<Link<'g>, LinkFailed> {
    UpstreamClient::new()
        .link(clients, zone, policy, entry, Instant::now() + UNTIL, gate)
        .await
}

/// A link that must work, closed at once, which reads the tickets that came after the handshake.
async fn linked_and_closed(
    clients: &XotClients,
    zone: &mut ZoneTls,
    policy: &PrimaryPolicy,
    entry: &EncryptedPrimary,
) {
    let gate = open();
    let link = link(clients, zone, policy, entry, &gate)
        .await
        .expect("a link");
    link.close(Instant::now() + UNTIL).await;
}
