//! The cap of connections of a policy, a relayed connection and the list of PROXY senders.

use super::*;

/// The service reads the connection cap of the policy it runs, and the read takes nothing: a
/// client at its cap reads `false`, and reads `true` again once its connection closes.
#[test]
fn the_service_reads_the_connection_cap_of_its_policy() {
    let service = service();
    let client: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    service.reload(
        Revision::new(1),
        Settings {
            rates: tadoru_core::RateLimits::off().with_connections(1),
            ..settings()
        },
    );
    assert!(service.admits_connection(client));
    assert!(
        service.admits_connection(client),
        "the first read took a place"
    );
    let permit = service.admit_connection(client).unwrap();
    assert!(!service.admits_connection(client));
    drop(permit);
    assert!(service.admits_connection(client));
}

/// A relayed connection is charged to the client its header names, and only while the load
/// balancer is listed. A relay that a revision removed spends nothing of the client's budget.
#[test]
fn a_relayed_connection_is_charged_to_its_client_while_listed() {
    let service = service();
    let balancer: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    let client: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    service.reload(
        Revision::new(1),
        Settings {
            rates: tadoru_core::RateLimits::off().with_connections(1),
            ..settings()
        },
    );
    assert!(
        service.admit_relayed_connection(balancer, client).is_none(),
        "unlisted"
    );
    assert!(
        service.admits_connection(client),
        "the unlisted relay spent the budget"
    );
    service.reload(
        Revision::new(2),
        Settings {
            rates: tadoru_core::RateLimits::off().with_connections(1),
            proxy_protocol_from: vec![dns_proto::IpNet::parse("192.0.2.10").unwrap()],
            ..settings()
        },
    );
    let permit = service
        .admit_relayed_connection(balancer, client)
        .expect("listed");
    assert!(
        !service.admits_connection(client),
        "the client was not charged"
    );
    assert!(
        service.admits_connection(balancer),
        "the balancer was charged"
    );
    drop(permit);
}

/// The list of load balancers comes from the policy that runs now, so a revision that adds a
/// source changes the next connection from it. A peer in the mapped form matches its IPv4
/// entry.
#[test]
fn a_revision_changes_who_must_send_a_proxy_header() {
    let service = service();
    let balancer: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    let mapped: std::net::IpAddr = "::ffff:192.0.2.10".parse().unwrap();
    service.reload(Revision::new(1), settings());
    assert!(!service.expects_proxy_header(balancer));
    service.reload(
        Revision::new(2),
        Settings {
            proxy_protocol_from: vec![dns_proto::IpNet::parse("192.0.2.0/28").unwrap()],
            ..settings()
        },
    );
    assert!(service.expects_proxy_header(balancer));
    assert!(service.expects_proxy_header(mapped));
    assert!(!service.expects_proxy_header("192.0.2.16".parse().unwrap()));
    service.reload(Revision::new(3), settings());
    assert!(!service.expects_proxy_header(balancer));
}

/// The observed part of an identity is the three things about the sender,
/// and none of the two about the answer.
#[test]
fn the_observed_part_carries_the_socket_and_nothing_else() {
    let ctx = context(Transport::Tcp);
    let observed = ctx.observed();
    assert_eq!(observed.client, ctx.client());
    assert_eq!(observed.arrived_on, ctx.arrived_on());
    assert_eq!(observed.transport, Transport::Tcp);
}
