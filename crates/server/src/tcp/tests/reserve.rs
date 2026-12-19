//! The reserve of the cap of a TCP listener: a quarter of it that strangers cannot take.

use super::*;
use tokio::net::TcpStream;

/// How long a connect, or the first octet of a connection, may take.
const PATIENCE: Duration = Duration::from_secs(5);

/// What a connection of a test listener does once it is admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    /// Say that it is served with one octet, and hold its admission until the peer closes.
    Hold,
    /// Say that it is served, and panic with its admission held.
    Panic,
}

/// A listener of `transport` on a port of 127.0.0.1, with the cap of `slots`. A connection of a
/// source of `proxy_protocol_from` reads its PROXY header first, as plain TCP and DoT read it.
/// Each connection then says that it is served with one octet, and holds its admission until the
/// peer closes. The sender that `exempt` names is a trusted reverse proxy.
fn listening(
    transport: Transport,
    service: DnsService,
    slots: Slots,
    exempt: fn(std::net::IpAddr) -> bool,
) -> (SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
    listening_on("127.0.0.1:0", transport, service, slots, exempt, Then::Hold)
}

/// [`listening`], on the address `on`, with each connection doing `then`.
fn listening_on(
    on: &str,
    transport: Transport,
    service: DnsService,
    slots: Slots,
    exempt: fn(std::net::IpAddr) -> bool,
    then: Then,
) -> (SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
    let bound = bind(on.parse().unwrap()).unwrap();
    let address = bound.address();
    let reading = service.clone();
    let task = tokio::spawn(accept_loop_within(
        bound,
        transport,
        slots,
        service,
        exempt,
        true,
        move |mut stream: tokio::net::TcpStream, mut admission, client, _arrived_on, listed| {
            let service = reading.clone();
            async move {
                if listed {
                    let deadline = tokio::time::Instant::now() + PATIENCE;
                    if relay(&mut stream, &mut admission, &service, client, deadline)
                        .await
                        .is_none()
                    {
                        return;
                    }
                }
                let _admission = admission;
                if stream.write_all(b"s").await.is_ok() {
                    assert_eq!(then, Then::Hold, "the handler of the connection panicked");
                    let mut rest = [0u8; 1];
                    let _ = stream.read(&mut rest).await;
                }
            }
        },
    ));
    (address, task)
}

/// A connection to `address` from `from`, where the listener serves it, or `None` where the
/// listener closed it before it was served.
async fn served(address: SocketAddr, from: &str) -> Option<TcpStream> {
    served_after(address, from, &[]).await
}

/// [`served`], for a connection that sends `first`, such as a PROXY header, before it reads.
async fn served_after(address: SocketAddr, from: &str, first: &[u8]) -> Option<TcpStream> {
    let from: std::net::IpAddr = from.parse().unwrap();
    let socket = match from {
        std::net::IpAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
        std::net::IpAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
    }
    .unwrap();
    socket.bind(SocketAddr::new(from, 0)).unwrap();
    let mut stream = tokio::time::timeout(PATIENCE, socket.connect(address))
        .await
        .expect("the connect")
        .unwrap();
    stream.write_all(first).await.unwrap();
    let mut octet = [0u8; 1];
    let read = tokio::time::timeout(PATIENCE, stream.read(&mut octet))
        .await
        .expect("the listener served or closed the connection");
    matches!(read, Ok(1)).then_some(stream)
}

/// A service with no rate limits, whose two recursion lists hold `plain` and `encrypted`, and
/// whose `proxy_protocol_from` holds `proxies`.
fn service_of(plain: &[&str], encrypted: &[&str], proxies: &[&str]) -> DnsService {
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            zones: zones(),
            rates: tadoru_core::RateLimits::off(),
            recursion: crate::testing::allowing(plain),
            encrypted_recursion: crate::testing::allowing(encrypted),
            proxy_protocol_from: proxies
                .iter()
                .map(|text| dns_proto::IpNet::parse(text).unwrap())
                .collect(),
            ..pipeline::Settings::default()
        },
    );
    service
}

fn nobody(_: std::net::IpAddr) -> bool {
    false
}

/// Strangers fill their three quarters of the cap, and the next stranger is closed, while a
/// client of the recursion list still gets a connection in the reserve. The cap holds both, and a
/// stranger that closes gives its slots back. Break: every connection takes the whole cap.
#[tokio::test]
async fn a_client_of_the_list_is_served_while_strangers_hold_three_quarters() {
    let service = service_of(&["127.0.0.2/32"], &[], &[]);
    let slots = Slots {
        all: 4,
        strangers: 3,
    };
    let (address, task) = listening(Transport::Tcp, service, slots, nobody);
    let mut strangers = Vec::new();
    for _ in 0..3 {
        strangers.push(served(address, "127.0.0.1").await.expect("a stranger"));
    }
    assert!(
        served(address, "127.0.0.1").await.is_none(),
        "a stranger took the reserve"
    );
    let client = served(address, "127.0.0.2").await;
    assert!(client.is_some(), "the client of the list was locked out");
    assert!(
        served(address, "127.0.0.2").await.is_none(),
        "the cap of the listener holds the reserve too"
    );
    drop(strangers.pop());
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        if served(address, "127.0.0.1").await.is_some() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the slots of a closed stranger never came back"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    task.abort();
}

/// Plain TCP gives the reserve to the clients of `allow_recursion`, and DoT and DoH to those of
/// `encrypted_allow_recursion`. Break: a listener that reads the list of another transport.
#[tokio::test]
async fn each_transport_gives_the_reserve_to_its_own_list() {
    for (transport, listed, stranger) in [
        (Transport::Tcp, "127.0.0.2", "127.0.0.3"),
        (Transport::Tls, "127.0.0.3", "127.0.0.2"),
        (Transport::Https, "127.0.0.3", "127.0.0.2"),
    ] {
        let service = service_of(&["127.0.0.2/32"], &["127.0.0.3/32"], &[]);
        let slots = Slots {
            all: 2,
            strangers: 1,
        };
        let (address, task) = listening(transport, service, slots, nobody);
        let first = served(address, stranger).await;
        assert!(first.is_some(), "{transport:?}: the first stranger");
        assert!(
            served(address, stranger).await.is_none(),
            "{transport:?}: {stranger} took the reserve"
        );
        assert!(
            served(address, listed).await.is_some(),
            "{transport:?}: {listed} was refused the reserve"
        );
        task.abort();
    }
}

/// A PROXY header of version 1 from a load balancer at 127.0.0.4, which names `client`.
fn header_naming(client: &str) -> Vec<u8> {
    crate::testing::proxy_v1(crate::proxy::Header::Proxied {
        source: SocketAddr::new(client.parse().unwrap(), 40000),
        destination: "127.0.0.1:53".parse().unwrap(),
    })
}

/// A load balancer of `proxy_protocol_from` takes the reserve, though it is in no recursion list,
/// here with a header that names no client, and so does a sender that the accept loop exempts,
/// as DoH exempts a reverse proxy of `http_trust`: each carries the connections of many clients.
/// Over DoT, whose connections read the header through `relay` of this module, as the test
/// listener does. Breaks: a load balancer, or an exempt sender, counted among the strangers at the
/// accept.
#[tokio::test]
async fn a_load_balancer_and_a_trusted_proxy_take_the_reserve() {
    let service = service_of(&[], &[], &["127.0.0.4/32"]);
    let slots = Slots {
        all: 3,
        strangers: 1,
    };
    let (address, task) = listening(Transport::Tls, service, slots, |ip| {
        ip == std::net::IpAddr::from([127, 0, 0, 5])
    });
    let _stranger = served(address, "127.0.0.1").await.expect("a stranger");
    assert!(served(address, "127.0.0.1").await.is_none());
    let local = crate::testing::proxy_v1(crate::proxy::Header::Local);
    let balancer = served_after(address, "127.0.0.4", &local).await;
    assert!(balancer.is_some(), "strangers locked the load balancer out");
    let proxy = served(address, "127.0.0.5").await;
    assert!(proxy.is_some(), "strangers locked the trusted proxy out");
    task.abort();
}

/// Behind a load balancer, the client that its header names decides: a stranger takes a slot among
/// those of strangers, and is closed when they are full, while a client of the list takes the
/// reserve. A stranger that leaves gives its slot back. Over plain TCP, and over DoT, whose list
/// is the encrypted one. Break: a load balancer whose strangers fill the reserve.
#[tokio::test]
async fn a_stranger_behind_a_load_balancer_takes_a_strangers_slot() {
    for (transport, list) in [
        (Transport::Tcp, "198.51.100.7"),
        (Transport::Tls, "198.51.100.8"),
    ] {
        let service = service_of(
            &["198.51.100.7/32"],
            &["198.51.100.8/32"],
            &["127.0.0.4/32"],
        );
        let slots = Slots {
            all: 4,
            strangers: 1,
        };
        let (address, task) = listening(transport, service, slots, nobody);
        let first = served_after(address, "127.0.0.4", &header_naming("203.0.113.1")).await;
        assert!(
            first.is_some(),
            "{transport:?}: the first stranger behind it"
        );
        assert!(
            served_after(address, "127.0.0.4", &header_naming("203.0.113.2"))
                .await
                .is_none(),
            "{transport:?}: a stranger behind the load balancer took the reserve"
        );
        assert!(
            served(address, "127.0.0.1").await.is_none(),
            "{transport:?}: the share of strangers is one"
        );
        let listed = served_after(address, "127.0.0.4", &header_naming(list)).await;
        assert!(
            listed.is_some(),
            "{transport:?}: the client of the list behind it"
        );
        drop(first);
        let deadline = tokio::time::Instant::now() + PATIENCE;
        while served_after(address, "127.0.0.4", &header_naming("203.0.113.3"))
            .await
            .is_none()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{transport:?}: the strangers' slot of a relayed stranger never came back"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        task.abort();
    }
}

/// A stranger that the full cap refuses gives back the slot it took among those of strangers.
/// Clients of the list fill the cap, two strangers are refused, and once the clients leave, two
/// strangers are served. Break: a refusal of the cap that keeps the strangers' slot.
#[tokio::test]
async fn a_stranger_refused_by_the_full_cap_gives_its_slot_back() {
    let service = service_of(&["127.0.0.2/32"], &[], &[]);
    let slots = Slots {
        all: 3,
        strangers: 2,
    };
    let (address, task) = listening(Transport::Tcp, service, slots, nobody);
    let mut listed = Vec::new();
    for _ in 0..3 {
        listed.push(
            served(address, "127.0.0.2")
                .await
                .expect("a client of the list"),
        );
    }
    assert!(served(address, "127.0.0.1").await.is_none());
    assert!(served(address, "127.0.0.1").await.is_none());
    drop(listed);
    let deadline = tokio::time::Instant::now() + PATIENCE;
    let mut strangers = Vec::new();
    while strangers.len() < 2 {
        match served(address, "127.0.0.1").await {
            Some(stream) => strangers.push(stream),
            None => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "a refused stranger kept its slot: {} served",
                    strangers.len()
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    task.abort();
}

/// A handler that panics gives its slots back as its task unwinds, so the next stranger is served.
/// Break: slots that a panic keeps.
#[tokio::test]
async fn a_stranger_whose_handler_panics_gives_its_slot_back() {
    let service = service_of(&[], &[], &[]);
    let slots = Slots {
        all: 2,
        strangers: 1,
    };
    let (address, task) = listening_on(
        "127.0.0.1:0",
        Transport::Tcp,
        service,
        slots,
        nobody,
        Then::Panic,
    );
    for round in 0..3 {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        while served(address, "127.0.0.1").await.is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "round {round}: the slot of a handler that panicked never came back"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    task.abort();
}

/// A `/48` that holds 250 connections open, here through the permits of the service, has the next
/// TCP connection inside it closed before it is served, and lets it in once one of them closes.
/// Break: a TCP listener that takes no seat of the network.
#[tokio::test]
async fn a_full_network_refuses_a_tcp_client() {
    if !crate::testing::ipv6_loopback() {
        return;
    }
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            zones: zones(),
            rates: tadoru_core::RateLimits::off().with_connections(1000),
            recursion: crate::testing::everybody(),
            ..pipeline::Settings::default()
        },
    );
    // `::1` sits in `::/48`, and so does `::2`.
    let mut held: Vec<_> = (0..pipeline::rate::NETWORK_CONNECTIONS)
        .map(|_| service.admit_connection("::2".parse().unwrap()).unwrap())
        .collect();
    let (address, task) = listening_on(
        "[::1]:0",
        Transport::Tcp,
        service,
        Slots::SERVED,
        nobody,
        Then::Hold,
    );
    assert!(
        served(address, "::1").await.is_none(),
        "the 251st of the /48"
    );
    held.pop();
    assert!(
        served(address, "::1").await.is_some(),
        "the seat that came back"
    );
    task.abort();
}

/// Each of the three DNS listeners over TCP counts its connections under the label of its own
/// transport, which is the transport whose recursion list gives the reserve. So a caller that
/// passes the wrong transport shows here, through the listeners that the server runs. Break: DoT
/// or DoH that passes plain TCP.
#[test]
fn each_listener_counts_under_its_own_transport() {
    let tally = crate::testing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let certificate: crate::tls::Live = Arc::new(arc_swap::ArcSwapOption::from_pointee(
                crate::tls::server_config(
                    crate::testing::certified(),
                    crate::tls::ClientOffer::Off,
                )
                .unwrap(),
            ));
            let tcp = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let tls = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let https = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addresses = [
                ("tcp", tcp.address()),
                ("tls", tls.address()),
                ("https", https.address()),
            ];
            let http: crate::https::LiveHttp = Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::https::Http::new(
                    String::from("/dns-query"),
                    "X-Forwarded-For",
                    crate::testing::access_list(&[]),
                )
                .unwrap(),
            ));
            let tasks = [
                tokio::spawn(serve_bound(
                    tcp,
                    DnsService::new(),
                    1232,
                    crate::testing::live_waits(Waits::DEFAULT),
                )),
                tokio::spawn(crate::tls::serve_bound(
                    tls,
                    Arc::clone(&certificate),
                    crate::tls::Challenges::default(),
                    DnsService::new(),
                    1232,
                    crate::testing::live_waits(Waits::DEFAULT),
                )),
                tokio::spawn(crate::https::serve_bound(
                    https,
                    certificate,
                    crate::tls::Challenges::default(),
                    http,
                    DnsService::new(),
                    1232,
                )),
            ];
            let mut open = Vec::new();
            for (label, address) in addresses {
                open.push(TcpStream::connect(address).await.unwrap());
                let deadline = tokio::time::Instant::now() + PATIENCE;
                while tally.gauge(telemetry::TCP_CONNECTIONS, "transport", label) < 1.0 {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "no connection counted under {label}"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            for label in ["tcp", "tls", "https"] {
                assert_eq!(
                    tally.gauge(telemetry::TCP_CONNECTIONS, "transport", label),
                    1.0,
                    "{label}"
                );
            }
            for task in tasks {
                task.abort();
            }
        });
    });
}
