//! What a look at the parent of a zone asks, and when it asks nothing.

use std::net::IpAddr;

use resolver::look::{DsAnswer, LOOK_SENDS, LookBudget, ParentReply};

use super::*;
use crate::NoLook;
use crate::look::{NameRule, name_rule};

/// The looks at the servers of a zone.
mod servers;

/// The settings of a server that forwards to `forwarder`, with a walk for its stubs whose root
/// hints all reach `server`, so no test asks a root server of the Internet.
fn forwarding(world: &World, forwarder: SocketAddr, server: SocketAddr) -> Settings {
    let walk = resolver::ROOT_HINTS
        .iter()
        .fold(walk(server), |walk, hint| walk.with_route(*hint, server))
        .with_hints(Vec::new());
    Settings {
        walk: Some(crate::WalkBase::Stubs(walk)),
        root_hints: resolver::ROOT_HINTS.to_vec(),
        ..world.settings(forwarder)
    }
}

/// The result of a look at `apex`, with the replies it gave.
async fn look(
    service: &DnsService,
    apex: &str,
) -> (Result<crate::ParentAsked, NoLook>, Vec<ParentReply>) {
    let (sender, mut replies) = tokio::sync::mpsc::channel(64);
    let budget = LookBudget::new(LOOK_SENDS);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let apex = name(apex);
    let looked = service.look_at_parent(&apex, &budget, deadline, sender);
    let read = async {
        let mut read = Vec::new();
        while let Some(reply) = replies.recv().await {
            read.push(reply);
        }
        read
    };
    tokio::join!(looked, read)
}

/// Break: ask the forwarder, or ask nothing where the walk of a server that forwards has no root
/// hints.
#[tokio::test]
async fn a_look_asks_from_the_root_where_the_server_forwards() {
    let world = World::new();
    let (server, asked) = world.serve().await;
    let (forwarder, forwarded) = world.serve().await;
    let service = DnsService::new().built_with(forwarding(&world, forwarder, server));
    let (looked, replies) = look(&service, CHILD).await;
    let looked = looked.unwrap();
    assert_eq!(looked.servers.zone, name("example."));
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].address, IpAddr::V4(SERVER));
    assert!(
        matches!(replies[0].ds, DsAnswer::Names(_)),
        "{:?}",
        replies[0].ds
    );
    assert!(!asked.lock().unwrap().is_empty());
    assert!(forwarded.lock().unwrap().is_empty());
}

/// The root hint of an operator with a root of its own: no address of a published root.
const OWN_ROOT: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 1);

/// Break: start at the published hints, whatever the configuration names. Each published hint
/// reaches a second server here, which must hear nothing.
#[tokio::test]
async fn a_look_asks_the_root_of_the_configuration() {
    let world = World::new();
    for forwards in [true, false] {
        let (own, asked) = world.serve().await;
        let (published, others) = world.serve().await;
        let (forwarder, forwarded) = world.serve().await;
        let walk = resolver::ROOT_HINTS
            .iter()
            .fold(walk(own), |walk, hint| walk.with_route(*hint, published))
            .with_route(OWN_ROOT.into(), own);
        let settings = match forwards {
            true => Settings {
                walk: Some(crate::WalkBase::Stubs(walk.with_hints(Vec::new()))),
                root_hints: vec![OWN_ROOT.into()],
                ..world.settings(forwarder)
            },
            false => Settings {
                walk: Some(crate::WalkBase::Root(
                    walk.with_hints(vec![OWN_ROOT.into()]),
                )),
                root_hints: vec![OWN_ROOT.into()],
                forwarding: crate::Forwarding::to(Vec::new()),
                ..world.settings(forwarder)
            },
        };
        let service = DnsService::new().built_with(settings);
        let (looked, replies) = look(&service, CHILD).await;
        assert_eq!(looked.unwrap().servers.zone, name("example."), "{forwards}");
        assert_eq!(replies.len(), 1, "{forwards}");
        assert!(!asked.lock().unwrap().is_empty(), "{forwards}");
        assert!(others.lock().unwrap().is_empty(), "{forwards}");
        assert!(forwarded.lock().unwrap().is_empty(), "{forwards}");
    }
}

/// Break: send a question for a name that a forward covers, for a name of local use, or with no
/// validator to judge the reply.
#[tokio::test]
async fn a_refused_look_sends_nothing() {
    let world = World::new();
    let (server, asked) = world.serve().await;
    let (forwarder, forwarded) = world.serve().await;
    let settings = forwarding(&world, forwarder, server);
    let covered = Settings {
        forwards: forward("example", forwarder, true),
        ..settings.clone()
    };
    let unjudged = Settings {
        dnssec: None,
        ..settings.clone()
    };
    for (settings, apex, why) in [
        (covered, CHILD, NoLook::Routed),
        (settings, "c.home.arpa.", NoLook::LocalUse),
        (unjudged, CHILD, NoLook::NoValidator),
    ] {
        let service = DnsService::new().built_with(settings);
        let (looked, replies) = look(&service, apex).await;
        assert_eq!(looked.unwrap_err(), why, "{apex}");
        assert!(replies.is_empty());
    }
    assert!(asked.lock().unwrap().is_empty());
    assert!(forwarded.lock().unwrap().is_empty());
}

/// Break: put the names of local use before a route over the parent, or match a name by its text
/// and not by whole labels.
#[tokio::test]
async fn a_route_over_the_parent_comes_before_the_names_of_local_use() {
    let world = World::new();
    let (server, _) = world.serve().await;
    let rule = |forwards: Option<&str>, apex: &str| {
        let mut settings = world.settings(server);
        if let Some(suffix) = forwards {
            settings.forwards = forward(suffix, server, true);
        }
        let service = DnsService::new().built_with(settings);
        name_rule(&service.inner.policy.load_full(), &name(apex))
    };
    for (forwards, apex, expected) in [
        (None, "corp.internal.", NameRule::LocalUse),
        (None, "internal.", NameRule::LocalUse),
        (None, "1.16.172.in-addr.arpa.", NameRule::LocalUse),
        (None, "32.172.in-addr.arpa.", NameRule::Walk),
        (None, "1.d.f.ip6.arpa.", NameRule::LocalUse),
        (None, "1.c.f.ip6.arpa.", NameRule::Walk),
        (None, "corp.lan.", NameRule::Walk),
        (None, "a.hometest.", NameRule::Walk),
        // Over the parent: the route says who holds the zone above.
        (Some("internal."), "corp.internal.", NameRule::Routed),
        // At the apex alone: the name stays of local use.
        (Some("corp.internal."), "corp.internal.", NameRule::LocalUse),
        (Some("c.example."), "c.example.", NameRule::Routed),
        (Some("example."), "c.example.", NameRule::Routed),
        (Some("other."), "c.example.", NameRule::Walk),
        (Some("."), "c.example.", NameRule::Routed),
    ] {
        assert_eq!(rule(forwards, apex), expected, "{forwards:?} {apex}");
    }
}

/// A private name whose parent does not exist, such as `corp.lan`, is not a name of local use. The
/// look asks the root, whose signed denial of the name says that no DS is there, so the end of the
/// signing of such a zone can have its wait.
/// Breaks: a name that the root denies gives no answer about its DS.
#[tokio::test]
async fn the_root_that_denies_a_name_says_that_it_has_no_ds() {
    let mut world = World::new();
    let mut denial = world.root.sign(vec![soa(".")]);
    for (owner, next) in [(".", "example"), ("example", "zz")] {
        denial.extend(world.root.sign(vec![nsec(owner, next, 300, CUT)]));
    }
    for (owner, rtype) in [
        ("lan.", RecordType::NS),
        ("lan.", RecordType::A),
        ("corp.lan.", RecordType::DS),
    ] {
        world.put(
            owner,
            rtype,
            Says::denial(denial.clone()).with(Rcode::NXDOMAIN),
        );
    }
    let (server, _) = world.serve().await;
    let (forwarder, _) = world.serve().await;
    let service = DnsService::new().built_with(forwarding(&world, forwarder, server));
    let (looked, replies) = look(&service, "corp.lan.").await;
    assert_eq!(looked.unwrap().servers.zone, Name::root());
    let denied = |reply: &ParentReply| matches!(reply.ds, DsAnswer::Absent);
    assert!(
        !replies.is_empty() && replies.iter().all(denied),
        "{replies:?}"
    );
}
