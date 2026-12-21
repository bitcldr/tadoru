use super::*;

use std::collections::BTreeSet;
use std::net::SocketAddr;

use tadoru_core::Transport;

fn listener(address: &str, transport: Transport) -> DnsListener {
    DnsListener {
        address: address.parse().unwrap(),
        transport,
    }
}

fn list(leases: &DnsLeases) -> Vec<DnsListener> {
    leases.subscribe().borrow().to_vec()
}

/// A dropped lease leaves the list, a later lease does not bring it back, and a withdraw and then
/// a drop take it out once. Break: key the set by the descriptor in place of the id (the old lease
/// of the same address then removes the new one).
#[test]
fn a_lease_leaves_the_list_once_and_for_good() {
    let leases = DnsLeases::new();
    let udp = listener("127.0.0.1:53", Transport::Udp);
    let tcp = listener("127.0.0.1:53", Transport::Tcp);
    let first = leases.lease(udp, true);
    let second = leases.lease(tcp, true);
    assert_eq!(list(&leases), vec![udp, tcp]);
    drop(first);
    assert_eq!(list(&leases), vec![tcp]);
    let third = leases.lease(listener("127.0.0.1:853", Transport::Tls), true);
    assert_eq!(
        list(&leases),
        vec![tcp, listener("127.0.0.1:853", Transport::Tls)]
    );
    leases.withdraw(second.id());
    drop(second);
    assert_eq!(
        list(&leases),
        vec![listener("127.0.0.1:853", Transport::Tls)]
    );
    // An old lease and a new one of the same descriptor: the late drop of the old one leaves the
    // new one.
    let old = leases.lease(udp, true);
    leases.withdraw(old.id());
    let new = leases.lease(udp, true);
    drop(old);
    assert!(list(&leases).contains(&udp), "the new lease stays");
    drop(new);
    drop(third);
    assert!(list(&leases).is_empty());
}

/// Random runs of leases, drops and withdraws, against a model that is a set of ids. The list is
/// always the descriptors of the ids alive, and a dropped id never comes back. A linear
/// congruential sequence picks the steps, so the run is the same each time. Break: publish before
/// the change of the set.
#[test]
fn the_list_is_always_the_leases_alive() {
    let mut seed: u64 = 0x5eed;
    let mut next = move |bound: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % bound
    };
    let leases = DnsLeases::new();
    let mut alive: Vec<(Lease, DnsListener)> = Vec::new();
    let mut gone: BTreeSet<u64> = BTreeSet::new();
    let transports = [
        Transport::Udp,
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
    ];
    for _ in 0..2_000 {
        match next(3) {
            0 => {
                let port = u16::try_from(next(4)).unwrap() + 53;
                let transport = transports[usize::try_from(next(5)).unwrap()];
                let one = DnsListener {
                    address: SocketAddr::new("127.0.0.1".parse().unwrap(), port),
                    transport,
                };
                alive.push((leases.lease(one, true), one));
            }
            1 if !alive.is_empty() => {
                let at = usize::try_from(next(u64::try_from(alive.len()).unwrap())).unwrap();
                let (lease, _) = alive.swap_remove(at);
                gone.insert(lease.id());
                drop(lease);
            }
            _ if !alive.is_empty() => {
                let at = usize::try_from(next(u64::try_from(alive.len()).unwrap())).unwrap();
                let (lease, _) = alive.swap_remove(at);
                gone.insert(lease.id());
                leases.withdraw(lease.id());
                // The task ends later, and its drop changes nothing.
                drop(lease);
            }
            _ => {}
        }
        let mut model: Vec<(u64, DnsListener)> = alive
            .iter()
            .map(|(lease, one)| (lease.id(), *one))
            .collect();
        model.sort_by_key(|(id, _)| *id);
        let model: Vec<DnsListener> = model.into_iter().map(|(_, one)| one).collect();
        assert_eq!(list(&leases), model);
        assert!(alive.iter().all(|(lease, _)| !gone.contains(&lease.id())));
    }
}

/// What a descriptor of a socket is to the order: it notes the list as it closes.
struct Socket {
    leases: Arc<DnsLeases>,
    seen: Arc<Mutex<Vec<Vec<DnsListener>>>>,
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.seen.lock().unwrap().push(list(&self.leases));
    }
}

/// How a task that serves ends, for [`the_lease_goes_before_the_last_handle_closes`].
#[derive(Debug, Clone, Copy)]
enum End {
    Return,
    Panic,
    AbortBeforePoll,
}

/// The lease is gone when the last descriptor of the socket closes: at a return of what the task
/// serves, at a panic of it, and at an abort before its first poll. What the task serves owns its
/// own descriptor, which closes first at a return and a panic, as the socket of a `Bound` does.
/// The handle that the `Hold` of `Leased` keeps is the last. Each join has a
/// deadline of five seconds. Break: drop the handles before the lease in
/// `release`.
#[test]
fn the_lease_goes_before_the_last_handle_closes() {
    let udp = listener("127.0.0.1:53", Transport::Udp);
    for end in [End::Return, End::Panic, End::AbortBeforePoll] {
        let leases = DnsLeases::new();
        let seen: Arc<Mutex<Vec<Vec<DnsListener>>>> = Arc::default();
        let socket = || Socket {
            leases: Arc::clone(&leases),
            seen: Arc::clone(&seen),
        };
        let owned = socket();
        let lease = leases.lease(udp, true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let leased = Leased::new(Hold::new(Some(lease), socket()), async move {
            let _owned = owned;
            tokio::task::yield_now().await;
            assert!(!matches!(end, End::Panic), "a serving task that panics");
        });
        let task = runtime.spawn(leased);
        if let End::AbortBeforePoll = end {
            task.abort();
        }
        let joined = runtime
            .block_on(async { tokio::time::timeout(std::time::Duration::from_secs(5), task).await })
            .expect("the task ends within five seconds");
        match end {
            End::Return => assert!(joined.is_ok()),
            End::Panic => assert!(joined.unwrap_err().is_panic()),
            End::AbortBeforePoll => assert!(joined.unwrap_err().is_cancelled()),
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{end:?}: both descriptors closed");
        assert_eq!(
            seen.last().unwrap(),
            &Vec::<DnsListener>::new(),
            "{end:?}: the lease was still there when the last descriptor closed"
        );
        if let End::Return | End::Panic = end {
            assert_eq!(
                seen[0],
                vec![udp],
                "{end:?}: the serving descriptor closed first"
            );
        }
        assert!(list(&leases).is_empty());
    }
}

/// A start that fails, as the start of a QUIC endpoint can: it takes the socket and drops it, and
/// no task ever runs. The `Hold` that was made before the start is the last descriptor, and the
/// lease is gone when it closes. Break: drop the handles before the lease in
/// `release` (the last descriptor closes while the lease is still in the list).
#[test]
fn a_failed_start_withdraws_the_lease_before_the_last_handle_closes() {
    let quic = listener("127.0.0.1:853", Transport::Quic);
    let leases = DnsLeases::new();
    let seen: Arc<Mutex<Vec<Vec<DnsListener>>>> = Arc::default();
    let socket = || Socket {
        leases: Arc::clone(&leases),
        seen: Arc::clone(&seen),
    };
    let bound = socket();
    let hold = Hold::new(Some(leases.lease(quic, true)), socket());
    // The start takes the bound socket and fails, which drops it while the hold is still open.
    let start = |bound: Socket| -> Result<(), ()> {
        drop(bound);
        Err(())
    };
    let started = start(bound);
    assert!(started.is_err());
    assert_eq!(
        seen.lock().unwrap().clone(),
        vec![vec![quic]],
        "the bound socket closed first"
    );
    drop(hold);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen.last().unwrap(),
        &Vec::<DnsListener>::new(),
        "the lease was still there when the last descriptor closed"
    );
    assert!(list(&leases).is_empty());
}

/// The tests of the leases through the listener set itself.
mod through_the_listeners {
    use super::*;
    use tadoru_core::Revision;

    use std::time::Duration;

    use pipeline::DnsService;
    use settings::{Node, Server, Snapshot};

    use crate::certificates;
    use crate::listeners::testing::{free_address, placed_pair};
    use crate::listeners::{Handles, Kind, Listeners, Running};

    /// A snapshot with the lists of `lists`, in the text of `node.toml`.
    fn snapshot(revision: u64, lists: &str) -> Snapshot {
        let raw: settings::raw::Node =
            toml::from_str(&format!("udp_workers = 1\nmetrics_listen = \"\"\n{lists}")).unwrap();
        let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        Snapshot::new(
            Revision::new(revision),
            node,
            Server::default(),
            settings::Blocking::default(),
            settings::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
    }

    /// Bind and serve `snapshot`, with the certificate that it names, as the write path does.
    fn apply(listeners: &Listeners, snapshot: &Snapshot) {
        let loaded = snapshot
            .node
            .tls_files()
            .map(|files| certificates::load(files).unwrap());
        listeners.bind_for(snapshot, loaded).unwrap();
        listeners.commit(snapshot, &DnsService::new());
    }

    fn sorted(mut list: Vec<DnsListener>) -> Vec<DnsListener> {
        list.sort_by_key(|one| (one.address, one.transport.label()));
        list
    }

    fn of(address: SocketAddr, transport: Transport) -> DnsListener {
        DnsListener { address, transport }
    }

    fn new_listeners() -> Arc<Listeners> {
        Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        )
        .0
    }

    /// Each kind of listener that serves DNS has the lease of its transports: plain has UDP and
    /// TCP, then TLS, HTTPS, QUIC and HTTP/3, which leases `h3`. Plain HTTP has
    /// none. A revision that keeps the plain address alone leaves it alone in the list. Break: lease
    /// an HTTP/3 listener as `https`, or publish nothing after a removal.
    #[tokio::test]
    async fn each_dns_listener_has_the_lease_of_its_transports() {
        let listeners = new_listeners();
        let dir = tempfile::tempdir().unwrap();
        let (chain, key) = placed_pair(dir.path(), 0);
        let [plain, tls, https, http, quic, http3] = [(); 6].map(|()| free_address());
        let files = format!(
            "tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            chain.display().to_string(),
            key.display().to_string()
        );
        let all = snapshot(
            1,
            &format!(
                "listen = [\"{plain}\"]\ntls_listen = [\"{tls}\"]\nhttps_listen = [\"{https}\"]\n\
                 http_listen = [\"{http}\"]\nquic_listen = [\"{quic}\"]\n\
                 http3_listen = [\"{http3}\"]\n{files}"
            ),
        );
        apply(&listeners, &all);
        let reader = listeners.dns_listeners();
        assert_eq!(
            sorted(reader.borrow().to_vec()),
            sorted(vec![
                of(plain, Transport::Udp),
                of(plain, Transport::Tcp),
                of(tls, Transport::Tls),
                of(https, Transport::Https),
                of(quic, Transport::Quic),
                of(http3, Transport::Http3),
            ])
        );
        let left = snapshot(2, &format!("listen = [\"{plain}\"]\n{files}"));
        apply(&listeners, &left);
        assert_eq!(
            sorted(reader.borrow().to_vec()),
            sorted(vec![of(plain, Transport::Udp), of(plain, Transport::Tcp)])
        );
    }

    /// A listener bound to a device, `lo` included, has no lease. Control: the same address with
    /// no device has one. Break: lease a listener of `lo`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_listener_on_a_device_has_no_lease() {
        if !crate::listeners::testing::devices_bind("a_listener_on_a_device_has_no_lease") {
            return;
        }
        let listeners = new_listeners();
        let plain = free_address();
        apply(
            &listeners,
            &snapshot(1, &format!("listen = [\"{plain}@lo\"]\n")),
        );
        assert_eq!(listeners.serving(), 1, "the listener serves");
        assert!(listeners.dns_listeners().borrow().is_empty());
        let other = free_address();
        apply(
            &listeners,
            &snapshot(2, &format!("listen = [\"{other}\"]\n")),
        );
        assert_eq!(listeners.dns_listeners().borrow().len(), 2);
    }

    /// The UDP task of a plain listener ends, and UDP leaves the list while TCP stays. Break: one
    /// lease for the pair.
    #[tokio::test]
    async fn the_end_of_the_udp_task_withdraws_udp_alone() {
        let listeners = new_listeners();
        let plain = free_address();
        apply(
            &listeners,
            &snapshot(1, &format!("listen = [\"{plain}\"]\n")),
        );
        let mut reader = listeners.dns_listeners();
        assert_eq!(reader.borrow().len(), 2);
        {
            let running = listeners.running.lock().unwrap();
            // The UDP task is spawned first.
            running[&(Kind::Plain, plain)].tasks[0].abort();
        }
        let left = tokio::time::timeout(
            Duration::from_secs(5),
            reader.wait_for(|list| list.len() == 1),
        )
        .await
        .expect("the abort reaches the list within five seconds")
        .unwrap()
        .to_vec();
        assert_eq!(left, vec![of(plain, Transport::Tcp)]);
    }

    /// A revision that drops a listener takes it out of the list before its tasks are aborted. The
    /// runtime has one thread, so no aborted task has run its drop when the commit returns. Break:
    /// leave the withdraw to the drop of the task.
    #[tokio::test]
    async fn a_dropped_listener_leaves_the_list_before_its_abort() {
        let listeners = new_listeners();
        let [first, second] = [(); 2].map(|()| free_address());
        apply(
            &listeners,
            &snapshot(1, &format!("listen = [\"{first}\", \"{second}\"]\n")),
        );
        assert_eq!(listeners.dns_listeners().borrow().len(), 4);
        apply(
            &listeners,
            &snapshot(2, &format!("listen = [\"{first}\"]\n")),
        );
        assert_eq!(
            sorted(listeners.dns_listeners().borrow().to_vec()),
            sorted(vec![of(first, Transport::Udp), of(first, Transport::Tcp)])
        );
    }

    /// A socket that the preflight bound and that no commit served has no lease. And a listener
    /// that this commit keeps serving, whose task ended before the commit returns, is not brought
    /// back by it: the commit publishes nothing of its own. Break: lease in `bind_checked`, or
    /// publish the list from the running set at the end of `commit` (the ended listener comes
    /// back).
    #[tokio::test]
    async fn no_lease_for_a_preflight_and_none_brought_back() {
        let listeners = new_listeners();
        let [plain, ended] = [(); 2].map(|()| free_address());
        // A listener that serves `ended`, whose task ends at once and withdraws its lease.
        let lease = listeners.dns_lease(ended, Transport::Udp, None).unwrap();
        let id = lease.id();
        tokio::spawn(Leased::new(Hold::new(Some(lease), ()), async {}))
            .await
            .unwrap();
        listeners.running.lock().unwrap().insert(
            (Kind::Plain, ended),
            Running {
                tasks: Vec::new(),
                quic: None,
                stop: None,
                udp_workers: Some(1),
                device: None,
                seen: crate::listeners::device::Seen::default(),
                handles: Handles::default(),
                leases: vec![id],
            },
        );
        // The revision keeps `ended`, which is served, so the preflight binds `plain` alone.
        let both = snapshot(1, &format!("listen = [\"{plain}\", \"{ended}\"]\n"));
        listeners.bind_for(&both, None).unwrap();
        assert!(listeners.dns_listeners().borrow().is_empty());
        listeners.commit(&both, &DnsService::new());
        assert_eq!(
            sorted(listeners.dns_listeners().borrow().to_vec()),
            sorted(vec![of(plain, Transport::Udp), of(plain, Transport::Tcp)])
        );
        assert_eq!(listeners.serving(), 2, "the commit keeps serving both");
    }
}

/// A listener bound to a device is in the list of every listener, with the scope of its address,
/// and not in the list of the DNS client. Its drop takes it out of both. Break: publish one list.
#[test]
fn a_listener_on_a_device_is_in_the_list_of_every_listener_alone() {
    let leases = DnsLeases::new();
    let plain = listener("127.0.0.1:53", Transport::Udp);
    let on_device = listener("[fe80::53%2]:53", Transport::Tcp);
    let first = leases.lease(plain, true);
    let second = leases.lease(on_device, false);
    assert_eq!(list(&leases), vec![plain]);
    let every = leases.subscribe_every().borrow().to_vec();
    assert_eq!(every, vec![plain, on_device]);
    let SocketAddr::V6(six) = every[1].address else {
        panic!("an IPv6 listener");
    };
    assert_eq!(six.scope_id(), 2);
    drop(second);
    assert_eq!(leases.subscribe_every().borrow().to_vec(), vec![plain]);
    drop(first);
}
