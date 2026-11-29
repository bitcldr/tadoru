//! The UDP doors of `console_listen`, over HTTP/3, where `console_http3` is on.
//!
//! The preflight binds the UDP socket of each address beside its TCP door, and the commit serves
//! it with the certificate that serves now. A change of certificate installs on each door, as on
//! DoH3. A revision that drops the door, or turns `console_http3` off, takes it out of the doors
//! that take a certificate and sends its stop: the door drains its connections for 10 seconds at
//! most, closes them, and frees its port about 11 and a quarter seconds after the stop. The places
//! of the doors are one set for the life of the process
//! ([`api::quic::Places`]).

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::task::JoinHandle;

use super::Listeners;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::listeners::console_http3";

/// The name of a UDP door in the log.
const TRANSPORT: &str = "console over HTTP/3";

/// How long the stop of the process gives the close of the UDP doors to reach their clients.
pub(crate) const CLOSE_FLUSH: std::time::Duration = std::time::Duration::from_secs(1);

impl Listeners {
    /// Start the UDP door on `bound`, on the certificate that serves now, or with none while ACME
    /// has not finished its first order. It joins the doors that a change of certificate installs
    /// on, and serves once [`Listeners::serve_doors`] gave it the state of the API. A peer of
    /// `api_trust` of the running generation has no cap of its own, as on a TCP door. `None` where
    /// no source of a certificate is named, which the configuration rules out for
    /// `console_listen`, or where the endpoint did not start.
    pub(super) fn spawn_console_http3(
        &self,
        address: SocketAddr,
        bound: api::quic::Bound,
    ) -> Option<(JoinHandle<()>, tokio::sync::oneshot::Sender<()>)> {
        let mut slots = self.slots();
        // No door starts once the stop of the process began: `close_doors` closes the table under
        // this lock, and the socket of the door drops here.
        if self.udp_places.alternatives().closed() {
            tracing::debug!(target: TARGET, %address, "a door of the console over HTTP/3 did not start at the stop");
            return None;
        }
        let Some(served) = slots.served.as_mut() else {
            tracing::error!(target: TARGET, %address, "no certificate for a door of the console over HTTP/3");
            return None;
        };
        // quinn starts the task that drives the socket, so this runs inside the runtime.
        let entered = self.runtime.enter();
        let crypto = served.quic.as_ref().map(|quic| Arc::clone(&quic.doors));
        let mut live = match api::quic::Live::start(bound, crypto) {
            Ok(live) => live,
            Err(error) => {
                tracing::error!(target: TARGET, %address, %error, "a door of the console over HTTP/3 did not start");
                return None;
            }
        };
        drop(entered);
        // Named once its endpoint serves, before the copy that its accept loop holds.
        live.name(self.udp_places.alternatives(), address);
        let accepting = live.accepting();
        served.doors.insert(address, live);
        drop(slots);
        tracing::info!(target: TARGET, %address, transport = TRANSPORT, "listening");

        let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
        let mut api = self.api.subscribe();
        let places = self.udp_places.clone();
        let task = self.runtime.spawn(async move {
            // A dropped sender stops the door too, so a door never outlives its entry.
            let mut stopping = std::pin::pin!(async {
                let _ = stopping.await;
            });
            let shared = tokio::select! {
                () = &mut stopping => return,
                state = api.wait_for(Option::is_some) => {
                    state.ok().and_then(|state| state.as_ref().map(Arc::clone))
                }
            };
            // The copy of the state, after the read lock of the channel is gone.
            let Some(state) = shared.map(|shared| api::ApiState::clone(&shared)) else {
                return;
            };
            let live = Arc::clone(&state.live);
            let exempt = move |peer| api::guard::trusts(&live.snapshot().node, peer);
            api::quic::serve(
                accepting,
                api::Door::Console,
                state,
                places,
                exempt,
                stopping,
            )
            .await;
            tracing::debug!(target: TARGET, %address, transport = TRANSPORT, "a door stopped");
        });
        Some((task, stop))
    }

    /// Stop installing certificates on the UDP door of `address`, which is about to stop. Its
    /// `Live` drops here, so the TCP door of the address names it no longer, and the socket closes
    /// once the drain of the door ends.
    pub(super) fn forget_door(&self, address: SocketAddr) {
        let mut slots = self.slots();
        if let Some(served) = slots.served.as_mut() {
            served.doors.remove(&address);
        }
    }

    /// Close every UDP door with `H3_NO_ERROR` at the stop of the process, a door that a revision
    /// removed and that still drains among them, and wait up to `bound` for the close to reach
    /// their clients, so a browser learns at once that the door went, rather than at its idle
    /// timeout. The TCP doors name none of them from the start of this call. It drains nothing: the
    /// stop of the process ends what runs.
    pub(crate) async fn close_doors(&self, bound: std::time::Duration) {
        // No TCP door names a door from here on, no later commit starts one, and no certificate
        // reaches one: each `Live` drops. Under the lock of the slots, which the start of a door
        // takes too.
        {
            let mut slots = self.slots();
            self.udp_places.alternatives().close();
            if let Some(served) = slots.served.as_mut() {
                served.doors.clear();
            }
        }
        let _ = tokio::time::timeout(bound, self.udp_places.close()).await;
    }
}

/// The UDP ports that the DNS listeners of `node` hold, on any address: `listen`, `quic_listen` and
/// `http3_listen`. The TCP doors of the console name no UDP door on such a port, because a browser
/// tries the port at every address of its name, in either family, and a DNS listener there takes
/// the handshake with the same certificate.
pub(super) fn dns_udp_ports(node: &config::Node) -> impl Iterator<Item = u16> + '_ {
    node.listen()
        .iter()
        .chain(node.quic_listen())
        .chain(node.http3_listen())
        .map(|entry| entry.address().port())
}
