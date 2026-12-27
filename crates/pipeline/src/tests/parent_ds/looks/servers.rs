//! What a look at the servers of a zone asks.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use resolver::look::{
    ApexDenial, Heard, KeysReply, NamedServer, ServerQuestion, ServerReply, ServersToAsk, Unasked,
};

use super::*;

fn soon() -> std::time::Instant {
    std::time::Instant::now() + Duration::from_secs(20)
}

/// A server name outside the zone, with its glue.
fn outside(text: &str, glue: &[Ipv4Addr]) -> NamedServer {
    NamedServer {
        name: name(text),
        glue: glue.iter().copied().map(IpAddr::V4).collect(),
        own: None,
    }
}

/// Only a name of the public tree is looked up. Each other one outside the zone is missing, also
/// where it has glue, and a name inside the zone needs no lookup.
/// Breaks: the rule of a name is not read. A name that is not looked up is not missing, loses its
/// glue, or reads as a failed lookup. A name inside the zone is under the rule too.
#[tokio::test]
async fn a_server_name_that_another_route_knows_is_not_looked_up() {
    let mut world = World::new();
    let at = |last| Ipv4Addr::new(192, 0, 2, last);
    let there = Says::answer(vec![record("ns2.example", RData::A(at(77)))]);
    world.put("ns2.example.", RecordType::A, there);
    let denied = || Says::denial(vec![soa("example")]);
    world.put("ns2.example.", RecordType::NS, denied());
    world.put("ns2.example.", RecordType::AAAA, denied());
    let (server, asked) = world.serve().await;
    let (forwarder, forwarded) = world.serve().await;
    let settings = Settings {
        forwards: forward("other", forwarder, true),
        ..forwarding(&world, forwarder, server)
    };
    let service = DnsService::new().built_with(settings);
    let names = [
        outside("ns2.example", &[]),
        outside("ns.other", &[]),
        outside("ns.corp.internal", &[at(78)]),
        NamedServer {
            own: Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            ..outside("ns.home.arpa", &[])
        },
    ];
    let budget = LookBudget::new(LOOK_SENDS);
    let found = service.addresses_of_servers(&names, &budget, soon()).await;
    let found = found.unwrap();
    let servers: Vec<Vec<IpAddr>> = (found.servers.iter())
        .map(|of_one| of_one.iter().copied().collect())
        .collect();
    let expected = [
        vec![at(77)],
        vec![],
        vec![at(78)],
        vec![Ipv4Addr::LOCALHOST],
    ];
    let expected = expected.map(|of_one| of_one.into_iter().map(IpAddr::V4).collect::<Vec<_>>());
    assert_eq!(servers, expected);
    let missing: Vec<_> = (found.missing.iter())
        .map(|one| (one.server.clone(), one.address, one.why))
        .collect();
    let lacks = |text: &str| (name(text), None, Unasked::Elsewhere);
    assert_eq!(missing, [lacks("ns.other"), lacks("ns.corp.internal")]);
    let asked = asked.lock().unwrap();
    assert!(asked.iter().any(|(name, _)| name == "ns2.example."));
    let covered = |name: &str| name.contains("other") || name.contains("internal");
    assert!(!asked.iter().any(|(name, _)| covered(name)), "{asked:?}");
    assert!(forwarded.lock().unwrap().is_empty());
}

/// A server name in another zone of this server has the address that the public tree gives, because
/// a resolver asks there.
/// Break: a name at or below a zone of this server is not looked up.
#[tokio::test]
async fn a_server_name_in_another_zone_here_gets_its_public_address() {
    let mut world = World::new();
    let public = Ipv4Addr::new(192, 0, 2, 79);
    let there = Says::answer(vec![record("ns.held.example", RData::A(public))]);
    world.put("ns.held.example.", RecordType::A, there);
    for (owner, qtype) in [
        ("held.example.", RecordType::NS),
        ("ns.held.example.", RecordType::NS),
        ("ns.held.example.", RecordType::AAAA),
    ] {
        world.put(owner, qtype, Says::denial(vec![soa("example")]));
    }
    let (server, _) = world.serve().await;
    let (forwarder, _) = world.serve().await;
    let text = "$ORIGIN held.example.\n$TTL 300\n@ IN SOA ns admin 1 3600 600 86400 300\n\
                @ IN NS ns\nns IN A 10.0.0.79\n";
    let settings = Settings {
        zones: zones_from(&[("held-example", "held.example.", text)]),
        ..forwarding(&world, forwarder, server)
    };
    let service = DnsService::new().built_with(settings);
    let budget = LookBudget::new(LOOK_SENDS);
    let names = [outside("ns.held.example", &[])];
    let found = service.addresses_of_servers(&names, &budget, soon()).await;
    let found = found.unwrap();
    assert_eq!(found.servers, [BTreeSet::from([IpAddr::V4(public)])]);
    assert!(found.missing.is_empty(), "{found:?}");
}

/// The servers of a private zone are asked at their addresses, and no other server gets a question.
/// Breaks: the rule for the parent of a zone is for its servers too. A server that validates nothing
/// looks with no clock.
#[tokio::test]
async fn the_servers_of_a_private_zone_are_asked() {
    const ZONE: &str = "corp.internal.";
    let mut world = World::new();
    let own = Signed::around_now(ZONE);
    world.put(ZONE, RecordType::DNSKEY, Says::answer(own.key_set()));
    let serial = Says::answer(own.sign(vec![soa(ZONE)]));
    world.put(ZONE, RecordType::SOA, serial);
    let (secondary, heard) = world.serve().await;
    let (server, asked) = world.serve().await;
    let (forwarder, forwarded) = world.serve().await;
    let settings = forwarding(&world, forwarder, server);
    let unjudged = Settings {
        dnssec: None,
        ..settings.clone()
    };
    let question = ServerQuestion {
        apex: name(ZONE),
        denial: ApexDenial::Nsec,
        keys: vec![own.dnskey.clone()],
    };
    let budget = LookBudget::new(LOOK_SENDS);

    let (to_ask, mut replies) = ServersToAsk::new([secondary]);
    let service = DnsService::new().built_with(settings);
    let looked = service.look_at_servers(to_ask, &question, &budget, soon());
    looked.await.unwrap();
    let mut last: Option<ServerReply> = None;
    while let Some(reply) = replies.recv().await {
        last = Some(reply);
    }
    let last = last.unwrap();
    assert_eq!((last.server, last.heard), (secondary, Heard::Authority));
    assert!(matches!(last.keys, KeysReply::Set(_)), "{last:?}");
    assert!(last.soa.iter().all(Option::is_some), "{last:?}");
    assert_eq!(heard.lock().unwrap().len(), 4);
    assert!(asked.lock().unwrap().is_empty());
    assert!(forwarded.lock().unwrap().is_empty());

    let (to_ask, mut replies) = ServersToAsk::new([secondary]);
    let service = DnsService::new().built_with(unjudged);
    let looked = service.look_at_servers(to_ask, &question, &budget, soon());
    assert_eq!(looked.await.unwrap_err(), NoLook::NoValidator);
    assert!(replies.recv().await.is_none());
}

/// A look that began keeps the rules of the server that it began with, also where a reload comes
/// between two of its stages.
/// Break: give a service that reads the configuration in force at each stage.
#[tokio::test]
async fn a_pinned_service_keeps_its_configuration_through_a_reload() {
    let mut world = World::new();
    let there = Says::answer(vec![record(
        "ns2.example",
        RData::A(Ipv4Addr::new(192, 0, 2, 77)),
    )]);
    world.put("ns2.example.", RecordType::A, there);
    for qtype in [RecordType::NS, RecordType::AAAA] {
        world.put("ns2.example.", qtype, Says::denial(vec![soa("example")]));
    }
    let (server, _) = world.serve().await;
    let (forwarder, _) = world.serve().await;
    let service = DnsService::new().built_with(forwarding(&world, forwarder, server));
    let pinned = service.pinned_for_look();
    let covered = Settings {
        forwards: forward("example", forwarder, true),
        ..forwarding(&world, forwarder, server)
    };
    service.reload(Revision::new(2), covered);

    let names = [outside("ns2.example", &[])];
    let budget = LookBudget::new(LOOK_SENDS);
    let found = pinned.addresses_of_servers(&names, &budget, soon()).await;
    assert!(found.unwrap().missing.is_empty());
    let found = service.addresses_of_servers(&names, &budget, soon()).await;
    assert_eq!(found.unwrap().missing.len(), 1);
}
