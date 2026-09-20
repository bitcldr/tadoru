//! The listeners, and how a new generation changes them.
//!
//! A snapshot swap cannot change a socket. So the listeners are reconciled
//! instead: compare what is running with what the new snapshot asks for, and
//! change the difference.
//!
//! The order is what makes it safe, and it is the order in `07-hot-reload.md`.
//! Binding happens **before** the generation is published, in [`Listeners::bind_for`],
//! which the configuration write path calls as its preflight. Publishing is a
//! pointer write. Serving is handing an already-bound socket to a task. Only the
//! first of the three can fail, and when it does, nothing has changed.
//!
//! This lives in the binary because the binary owns the runtime and because
//! `config` must not depend on `server` (`docs/00-project/01-architecture.md`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use config::Snapshot;
use pipeline::DnsService;
use tokio::task::JoinHandle;

/// One address, bound on both transports and serving on neither yet.
struct Prepared {
    address: SocketAddr,
    udp: server::udp::Bound,
    tcp: server::tcp::Bound,
}

/// One address that is being served.
struct Running {
    /// Aborting these stops the listener. A `JoinHandle` rather than a channel,
    /// because a listener has nothing to say when it is asked to stop and the
    /// sockets close with the task.
    tasks: Vec<JoinHandle<()>>,
}

/// The listeners this server runs.
pub struct Listeners {
    max_udp_payload: u16,
    /// What the last preflight bound, and which revision it was bound for.
    ///
    /// One slot, not a map. The write path preflights and commits one command
    /// with its lock held, so there is never a second candidate waiting. What
    /// can be left here is a candidate whose command was refused **after** its
    /// preflight, and the next preflight drops it, which is what gives its ports
    /// back. Found by review: a map keyed by revision held those sockets until
    /// some later revision happened to commit.
    prepared: Mutex<Option<(u64, Vec<Prepared>)>>,
    running: Mutex<HashMap<SocketAddr, Running>>,
    /// Where listener tasks are started.
    ///
    /// Held rather than taken from the ambient runtime, because the caller is the
    /// configuration write path: it runs on the watcher's thread, or on the
    /// thread that started the server, and neither is inside the runtime.
    runtime: tokio::runtime::Handle,
    /// Told when a listener stops on its own, which is a failure of the promise
    /// the server makes rather than an ordinary event.
    stopped: tokio::sync::mpsc::UnboundedSender<String>,
}

impl Listeners {
    pub fn new(
        max_udp_payload: u16,
        runtime: tokio::runtime::Handle,
    ) -> (Arc<Self>, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let (stopped, stopping) = tokio::sync::mpsc::unbounded_channel();
        (
            Arc::new(Self {
                max_udp_payload,
                prepared: Mutex::new(None),
                running: Mutex::new(HashMap::new()),
                runtime,
                stopped,
            }),
            stopping,
        )
    }

    /// Bind whatever this snapshot asks for and is not already served.
    ///
    /// This is the preflight. It runs on the thread that submits the command,
    /// with the configuration lock held and no async runtime, which is why the
    /// binds are synchronous.
    ///
    /// An address that is already served is not rebound. `SO_REUSEPORT` would
    /// allow it, and binding a second set of sockets for an address that is
    /// already answering would spread that address's traffic across sockets
    /// nobody is going to serve.
    pub fn bind_for(&self, snapshot: &Snapshot) -> Result<(), String> {
        // Whatever a previous preflight left belonged to a command that was
        // refused, and its sockets are still bound. They go **before** anything
        // is bound here, or this bind fails against our own leftovers when the
        // new generation asks for the same address. Found by review.
        self.forget_prepared();

        let served: Vec<SocketAddr> = match self.running.lock() {
            Ok(running) => running.keys().copied().collect(),
            Err(poisoned) => poisoned.into_inner().keys().copied().collect(),
        };

        // From the snapshot being bound for, which is what makes `udp_workers`
        // a setting rather than a guess. An address that is already served keeps
        // the sockets it has, so changing the count for one of those is a
        // restart, and the feature file says so.
        let workers = snapshot.node.udp_workers().count();

        let mut prepared = Vec::new();
        for address in snapshot.node.listen() {
            if served.contains(address) {
                continue;
            }
            let udp = server::udp::bind_all(*address, workers)
                .map_err(|error| format!("cannot listen on {address} over UDP: {error}"))?;
            let tcp = server::tcp::bind(*address)
                .map_err(|error| format!("cannot listen on {address} over TCP: {error}"))?;
            prepared.push(Prepared {
                address: *address,
                udp,
                tcp,
            });
        }

        match self.prepared.lock() {
            Ok(mut waiting) => *waiting = Some((snapshot.revision, prepared)),
            Err(poisoned) => *poisoned.into_inner() = Some((snapshot.revision, prepared)),
        }
        Ok(())
    }

    /// Give back whatever a preflight bound and nothing committed.
    fn forget_prepared(&self) {
        let dropped = match self.prepared.lock() {
            Ok(mut waiting) => waiting.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some((revision, sockets)) = dropped
            && !sockets.is_empty()
        {
            tracing::debug!(
                revision,
                addresses = sockets.len(),
                "gave back sockets bound for a change that was refused"
            );
        }
    }

    /// Serve what was bound for this revision, and stop what it does not want.
    ///
    /// Neither half can fail: serving is handing over a socket that is already
    /// bound, and stopping is aborting a task.
    pub fn commit(&self, snapshot: &Snapshot, service: &DnsService) {
        // What the preflight for this revision bound. Anything bound for another
        // one belonged to a command that was refused, and dropping it here gives
        // its ports back.
        let taken = match self.prepared.lock() {
            Ok(mut waiting) => waiting.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        let mine = match taken {
            Some((revision, prepared)) if revision == snapshot.revision => prepared,
            Some((revision, dropped)) => {
                tracing::debug!(
                    revision,
                    addresses = dropped.len(),
                    "gave back sockets bound for a change that was refused"
                );
                Vec::new()
            }
            None => Vec::new(),
        };

        let mut running = match self.running.lock() {
            Ok(running) => running,
            Err(poisoned) => poisoned.into_inner(),
        };

        for Prepared { address, udp, tcp } in mine {
            let mut tasks = Vec::with_capacity(2);
            for (transport, task) in [
                ("UDP", self.spawn_udp(address, udp, service.clone())),
                ("TCP", self.spawn_tcp(address, tcp, service.clone())),
            ] {
                tracing::info!(%address, transport, "listening");
                tasks.push(task);
            }
            running.insert(address, Running { tasks });
        }

        // What the new snapshot does not ask for. Aborted after the new
        // listeners are serving, so an address that stays in the list is never
        // unserved for a moment.
        let wanted = snapshot.node.listen();
        let gone: Vec<SocketAddr> = running
            .keys()
            .copied()
            .filter(|address| !wanted.contains(address))
            .collect();
        for address in gone {
            if let Some(Running { tasks }) = running.remove(&address) {
                for task in tasks {
                    task.abort();
                }
                tracing::info!(%address, "stopped listening");
            }
        }
    }

    /// How many addresses are being served, for the startup log and a test.
    pub fn serving(&self) -> usize {
        match self.running.lock() {
            Ok(running) => running.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// The addresses being served, for a test that checks which ones.
    #[cfg(test)]
    fn addresses(&self) -> Vec<SocketAddr> {
        let mut addresses: Vec<SocketAddr> = match self.running.lock() {
            Ok(running) => running.keys().copied().collect(),
            Err(poisoned) => poisoned.into_inner().keys().copied().collect(),
        };
        addresses.sort_unstable();
        addresses
    }

    fn spawn_udp(
        &self,
        address: SocketAddr,
        bound: server::udp::Bound,
        service: DnsService,
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        self.runtime.spawn(async move {
            let outcome = server::udp::serve_bound(bound, service, max_udp_payload).await;
            let _ = stopped.send(match outcome {
                Ok(()) => format!("the UDP listener on {address} stopped"),
                Err(error) => format!("the UDP listener on {address} failed: {error}"),
            });
        })
    }

    fn spawn_tcp(
        &self,
        address: SocketAddr,
        bound: server::tcp::Bound,
        service: DnsService,
    ) -> JoinHandle<()> {
        let stopped = self.stopped.clone();
        let max_udp_payload = self.max_udp_payload;
        self.runtime.spawn(async move {
            let outcome = server::tcp::serve_bound(bound, service, max_udp_payload).await;
            let _ = stopped.send(match outcome {
                Ok(()) => format!("the TCP listener on {address} stopped"),
                Err(error) => format!("the TCP listener on {address} failed: {error}"),
            });
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use config::{Node, Server, Snapshot};

    /// A snapshot that listens on these addresses and nothing else.
    ///
    /// Built through the validating path, so the addresses go through the same
    /// checks a file's would.
    fn listening_on(revision: u64, addresses: &[SocketAddr]) -> Snapshot {
        let listen = addresses
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [{listen}]\nudp_workers = 1\nmetrics_listen = \"\"\n"
        ))
        .unwrap();
        let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        Snapshot::new(
            revision,
            node,
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    }

    /// An address the operating system just gave us, and gave back.
    ///
    /// Bound and dropped, so the port is free and almost certainly still free a
    /// moment later. Asking for a fixed port would collide with whatever else
    /// runs on the machine.
    fn free_address() -> SocketAddr {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap()
    }

    /// The whole cycle: bind for a snapshot, serve it, then serve one that does
    /// not want it.
    ///
    /// The addresses are asked a real question at each step, because the map this
    /// keeps is bookkeeping and the socket is the thing that matters. Found by
    /// review: the first version asserted the bookkeeping alone.
    #[tokio::test]
    async fn an_address_that_leaves_the_list_stops_being_served() {
        let (listeners, _stopping) = Listeners::new(1232, tokio::runtime::Handle::current());
        let service = DnsService::new();
        let first = free_address();
        let second = free_address();

        let both = listening_on(1, &[first, second]);
        listeners.bind_for(&both).unwrap();
        listeners.commit(&both, &service);
        assert_eq!(listeners.addresses(), sorted(&[first, second]));
        assert!(answers(first).await, "the first address does not answer");
        assert!(answers(second).await, "the second address does not answer");

        // A generation that keeps one and drops the other.
        let one = listening_on(2, &[first]);
        listeners.bind_for(&one).unwrap();
        listeners.commit(&one, &service);
        assert_eq!(listeners.addresses(), vec![first]);
        assert_eq!(listeners.serving(), 1);
        assert!(answers(first).await, "the address that stayed stopped");
        assert!(
            !answers(second).await,
            "the address that left the list is still answering"
        );
    }

    /// Whether a DNS query to this address is answered.
    ///
    /// One datagram and a short wait. Nothing else is listening on a port the
    /// operating system just handed out, so silence means this server is not.
    async fn answers(address: SocketAddr) -> bool {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // A minimal query for `example.test`, which the pipeline answers from its
        // own data and without an upstream.
        let mut query = vec![0x33, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
        if socket.send_to(&query, address).await.is_err() {
            return false;
        }
        let mut answer = vec![0u8; 512];
        tokio::time::timeout(
            std::time::Duration::from_millis(500),
            socket.recv_from(&mut answer),
        )
        .await
        .is_ok_and(|received| received.is_ok())
    }

    /// An address that is already served is not bound again, and it keeps
    /// serving across a generation that still asks for it.
    #[tokio::test]
    async fn an_address_that_stays_is_not_rebound() {
        let (listeners, _stopping) = Listeners::new(1232, tokio::runtime::Handle::current());
        let service = DnsService::new();
        let address = free_address();

        let first = listening_on(1, &[address]);
        listeners.bind_for(&first).unwrap();
        listeners.commit(&first, &service);
        let before = listeners.addresses();

        let second = listening_on(2, &[address]);
        listeners.bind_for(&second).unwrap();
        listeners.commit(&second, &service);

        assert_eq!(listeners.addresses(), before);
        assert_eq!(listeners.serving(), 1);
    }

    /// A port something else holds is refused by the preflight, and nothing is
    /// served because of it.
    #[tokio::test]
    async fn a_port_that_is_held_is_refused_by_the_preflight() {
        let (listeners, _stopping) = Listeners::new(1232, tokio::runtime::Handle::current());
        let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = held.local_addr().unwrap();

        let wanted = listening_on(1, &[address]);
        let problem = listeners
            .bind_for(&wanted)
            .expect_err("the address is held by this test");
        assert!(problem.contains(&address.to_string()), "{problem}");
        assert_eq!(listeners.serving(), 0);
    }

    /// Sockets bound for a change that was refused are given back at the next
    /// commit, rather than held for the life of the process.
    #[tokio::test]
    async fn sockets_bound_for_a_refused_change_are_given_back() {
        let (listeners, _stopping) = Listeners::new(1232, tokio::runtime::Handle::current());
        let service = DnsService::new();
        let running = free_address();
        let abandoned = free_address();

        // Revision 1 serves one address.
        let first = listening_on(1, &[running]);
        listeners.bind_for(&first).unwrap();
        listeners.commit(&first, &service);

        // Revision 2 binds another and is then refused, so nothing commits it.
        listeners
            .bind_for(&listening_on(2, &[running, abandoned]))
            .unwrap();

        // Revision 3 does not want it. Committing 3 drops what 2 bound, so the
        // port is free again.
        let third = listening_on(3, &[running]);
        listeners.bind_for(&third).unwrap();
        listeners.commit(&third, &service);
        assert_eq!(listeners.addresses(), vec![running]);

        std::net::UdpSocket::bind(abandoned)
            .expect("the socket bound for the refused change was not given back");
    }

    fn sorted(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut sorted = addresses.to_vec();
        sorted.sort_unstable();
        sorted
    }
}
