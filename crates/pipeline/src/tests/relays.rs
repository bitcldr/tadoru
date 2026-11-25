use super::*;

const BALANCER: &str = "203.0.113.1";

fn trust(text: &str) -> Vec<dns_proto::IpNet> {
    vec![dns_proto::IpNet::parse(text).expect("a range")]
}

/// The peer at `address`, as a socket reports it.
fn at(address: &str) -> PeerAddress {
    let address = address.parse().expect("an address");
    crate::tests::peer(std::net::SocketAddr::new(address, 40000))
}

fn claim(sender: &str, header: Option<&str>) -> Option<HttpClaim> {
    Some(HttpClaim {
        sender: sender.parse().expect("an address"),
        header: header.map(Box::from),
    })
}

/// Each claim against each list: the PROXY header where the peer is listed, the HTTP
/// header where the sender is trusted, and the header name without case. A QUIC peer
/// never reads `proxy_protocol_from`, and `doh.sock` reads the header name alone.
#[test]
fn each_claim_is_held_to_its_list() {
    let peer = at(BALANCER);
    let listed = Settings {
        proxy_protocol_from: trust("203.0.113.0/24"),
        http_trust: crate::tests::access_list(&["198.51.100.7"]),
        ..Settings::default()
    };
    let ip = |proxy_header: bool, http: Option<HttpClaim>| Relays::Ip { proxy_header, http };
    assert!(ip(true, None).trusted_by(peer, &listed));
    assert!(
        !ip(false, None).trusted_by(peer, &listed),
        "a listed peer sent none"
    );
    assert!(
        !ip(true, None).trusted_by(peer, &Settings::default()),
        "an unlisted peer sent one"
    );
    assert!(Relays::PLAIN.trusted_by(peer, &Settings::default()));
    // The check takes a peer, which is never in the mapped form, so it needs no clean of its own.
    let mapped = "[::ffff:203.0.113.1]:40000".parse().expect("an address");
    assert_eq!(PeerAddress::new(mapped), None, "a peer in the mapped form");

    let trusted_sender = claim("198.51.100.7", Some("X-Forwarded-For"));
    assert!(ip(true, trusted_sender.clone()).trusted_by(peer, &listed));
    let other_case = claim("198.51.100.7", Some("x-forwarded-FOR"));
    assert!(
        ip(true, other_case).trusted_by(peer, &listed),
        "case decided"
    );
    let other_header = claim("198.51.100.7", Some("X-Real-IP"));
    assert!(
        !ip(true, other_header).trusted_by(peer, &listed),
        "another header passed"
    );
    let untrusted = claim("192.0.2.9", Some("X-Forwarded-For"));
    assert!(
        !ip(true, untrusted).trusted_by(peer, &listed),
        "an untrusted sender's header"
    );
    let unread = claim("198.51.100.7", None);
    assert!(
        !ip(true, unread).trusted_by(peer, &listed),
        "a sender the policy trusts, answered as its own"
    );
    assert!(ip(true, claim("192.0.2.9", None)).trusted_by(peer, &listed));

    let quic = Relays::Quic { http: None };
    assert!(quic.trusted_by(peer, &listed), "QUIC read the PROXY list");
    let socket = Relays::UnixSocket {
        header: Box::from("x-forwarded-for"),
    };
    assert!(socket.trusted_by(at("127.0.0.1"), &listed));
    let socket = Relays::UnixSocket {
        header: Box::from("X-Real-IP"),
    };
    assert!(!socket.trusted_by(at("127.0.0.1"), &listed));
    let socket = Relays::UnixSocket {
        header: Box::from("X-Forwarded-For"),
    };
    let loopback_listed = Settings {
        proxy_protocol_from: trust("127.0.0.1"),
        ..Settings::default()
    };
    assert!(
        socket.trusted_by(at("127.0.0.1"), &loopback_listed),
        "the placeholder address of doh.sock met the PROXY list"
    );
}

/// A deny entry of `http_trust` takes a sender out of a wider entry, at the check of
/// each claim. Its header is not believed, and a request that the transport
/// answered as its own passes. A claim of the IPv4-mapped form meets the deny entry of
/// its IPv4 address. A deny entry of a neighbour leaves the sender trusted.
#[test]
fn a_deny_entry_takes_a_sender_out_of_the_list() {
    let peer = at("192.0.2.80");
    let holed = Settings {
        http_trust: crate::tests::access_list(&["198.51.100.0/24", "!198.51.100.7"]),
        ..Settings::default()
    };
    let held = |sender: &str, header: Option<&str>| {
        Relays::Ip {
            proxy_header: false,
            http: claim(sender, header),
        }
        .trusted_by(peer, &holed)
    };
    let header = Some("X-Forwarded-For");
    assert!(!held("198.51.100.7", header), "a denied sender's header");
    assert!(
        !held("::ffff:198.51.100.7", header),
        "a mapped denied sender"
    );
    assert!(held("198.51.100.7", None), "a denied sender, as its own");
    assert!(held("198.51.100.8", header), "a sender beside the deny");
    assert!(held("::ffff:198.51.100.8", header), "a mapped sender");
    assert!(!held("198.51.100.8", None), "a trusted sender, as its own");
    let quic = Relays::Quic {
        http: claim("198.51.100.7", header),
    };
    assert!(!quic.trusted_by(peer, &holed), "HTTP/3 read another list");

    let neighbour = Settings {
        http_trust: crate::tests::access_list(&["198.51.100.0/24", "!198.51.100.9"]),
        ..Settings::default()
    };
    let relays = Relays::Ip {
        proxy_header: false,
        http: claim("198.51.100.7", header),
    };
    assert!(relays.trusted_by(peer, &neighbour));
}

/// A revision adds a deny entry of a trusted sender while its request waits. The claim
/// that the transport made under the old list gets `Close` and no answer, as after a
/// revision that removes the sender.
#[tokio::test]
async fn a_deny_entry_added_while_a_request_waits_refuses_its_claim() {
    let service = DnsService::new().built_with(Settings {
        http_trust: crate::tests::access_list(&["198.51.100.0/24"]),
        ..zoned_settings()
    });
    let claimed = || {
        context(Transport::Https)
            .with_client(crate::tests::peer(
                "198.51.100.7:40000".parse().expect("an address"),
            ))
            .with_relays(Relays::Ip {
                proxy_header: false,
                http: claim("198.51.100.7", Some("X-Forwarded-For")),
            })
            .with_gate(Arc::new(ConnectionGate::default()))
    };
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    assert_eq!(
        service.handle(&query, claimed(), &mut out).await,
        Response::Answered
    );

    let running = service.settings();
    service.reload(
        Revision::new(2),
        Settings {
            http_trust: crate::tests::access_list(&["198.51.100.0/24", "!198.51.100.7"]),
            ..running
        },
    );
    let mut out = Vec::new();
    assert_eq!(
        service.handle(&query, claimed(), &mut out).await,
        Response::Close
    );
    assert!(out.is_empty(), "the refused claim wrote an answer");
}

/// A revision removes the load balancer while its connection is open. The next query
/// gets `Close` and no answer, and the gate of the connection drains, so a revision that
/// restores the trust admits nothing more on it.
#[tokio::test]
async fn a_revoked_claim_closes_the_connection_with_no_answer() {
    let service = DnsService::new().built_with(Settings {
        proxy_protocol_from: trust("203.0.113.0/24"),
        ..zoned_settings()
    });
    let gate = Arc::new(ConnectionGate::default());
    let relayed = || {
        context(Transport::Tcp)
            .with_client(crate::tests::peer(SocketAddr::new(
                BALANCER.parse().expect("an address"),
                40000,
            )))
            .with_relays(Relays::Ip {
                proxy_header: true,
                http: None,
            })
            .with_gate(Arc::clone(&gate))
    };
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    assert_eq!(
        service.handle(&query, relayed(), &mut out).await,
        Response::Answered
    );

    let running = service.settings();
    service.reload(
        Revision::new(2),
        Settings {
            proxy_protocol_from: Vec::new(),
            ..running.clone()
        },
    );
    let mut out = Vec::new();
    assert_eq!(
        service.handle(&query, relayed(), &mut out).await,
        Response::Close
    );
    assert!(out.is_empty(), "the refused query wrote an answer");
    assert!(gate.is_draining());

    service.reload(Revision::new(3), running);
    let mut out = Vec::new();
    assert_eq!(
        service.handle(&query, relayed(), &mut out).await,
        Response::Close,
        "a drained gate admitted a query"
    );
}

/// `admit_request` makes the two checks of `handle` with no query: a claim that the
/// running policy trusts is admitted with a deadline, a revoked one is refused and drains
/// the gate, and a drained gate admits nothing, even under the policy of before. A request
/// with no gate is admitted. Break: `admit_request` that skips the claims, or the gate.
#[tokio::test]
async fn a_request_with_no_query_is_admitted_as_a_query_is() {
    let service = DnsService::new().built_with(Settings {
        proxy_protocol_from: trust("203.0.113.0/24"),
        ..zoned_settings()
    });
    let gate = Arc::new(ConnectionGate::default());
    let ungated = || {
        context(Transport::Https)
            .with_client(crate::tests::peer(SocketAddr::new(
                BALANCER.parse().expect("an address"),
                40000,
            )))
            .with_relays(Relays::Ip {
                proxy_header: true,
                http: None,
            })
    };
    let relayed = || ungated().with_gate(Arc::clone(&gate));
    let before = tokio::time::Instant::now();
    let admitted = service.admit_request(&relayed()).expect("admitted");
    assert!(admitted >= before + zoned_settings().deadline);
    assert!(!gate.is_draining());

    let running = service.settings();
    service.reload(
        Revision::new(2),
        Settings {
            proxy_protocol_from: Vec::new(),
            ..running.clone()
        },
    );
    assert_eq!(service.admit_request(&relayed()), None, "a revoked claim");
    assert!(gate.is_draining(), "the revoked claim drained the gate");

    service.reload(Revision::new(3), running);
    assert_eq!(service.admit_request(&relayed()), None, "a drained gate");
    let gateless = ungated();
    assert!(service.admit_request(&gateless).is_some());
}
