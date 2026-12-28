//! The list that the resolver makes of the servers of a parent, from two servers on loopback, up to
//! the words for a KSK.

use std::sync::Arc;
use std::time::Duration;

use dns_proto::{Class, Message, Record, Ttl};
use resolver::look::LookBudget;
use resolver::{Delegations, Iteration, Limits, UpstreamClient};
use signer::{
    Lengths, ParentSeen, RolloverChoice, RolloverFacts, RolloverGoal, RolloverStatement,
    StatedFact, judge_rollover,
};
use tokio::net::UdpSocket;

use super::*;

fn record(owner: &str, data: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), data)
}

fn ns(owner: &str, target: &str) -> Record<'static> {
    record(owner, RData::Ns(name(target)))
}

fn address(owner: &str, address: IpAddr) -> Record<'static> {
    let data = match address {
        IpAddr::V4(address) => RData::A(address),
        IpAddr::V6(address) => RData::Aaaa(address),
    };
    record(owner, data)
}

/// A server on loopback that has authority for `records`, and that refers each other name below `test`
/// where it has a `cut`.
async fn serves(records: Vec<Record<'static>>, cut: Vec<Record<'static>>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let at = socket.local_addr().unwrap();
    let soa = record("test", {
        let text = "$TTL 300\n@ SOA ns1 admin 20 3600 600 86400 300\n@ NS ns1\nns1 A 192.0.2.9\n";
        let zone = Zone::read(ZoneId::new("soa").unwrap(), name("test"), text).unwrap();
        RData::Soa(zone.soa().clone())
    });
    tokio::spawn(async move {
        let mut buffer = vec![0; 4096];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let query = Message::parse(&buffer[..length]).unwrap();
            let asked = query.questions[0].clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            let is_it = |record: &&Record<'static>| {
                record.name == asked.name && record.record_type() == asked.qtype
            };
            reply.answers = records.iter().filter(is_it).cloned().collect();
            if reply.answers.is_empty() && !cut.is_empty() && asked.name != Name::root() {
                let is_ns = |one: &&Record<'static>| one.record_type() == RecordType::NS;
                reply.authorities = cut.iter().filter(is_ns).cloned().collect();
                reply.additionals = cut.iter().filter(|one| !is_ns(one)).cloned().collect();
            } else {
                reply.flags = reply.flags.with_authoritative(true);
                if reply.answers.is_empty() {
                    reply.authorities = vec![soa.clone()];
                }
            }
            let mut wire = Vec::new();
            reply.write(&mut wire).unwrap();
            socket.send_to(&wire, from).await.unwrap();
        }
    });
    at
}

/// The list of the servers of `test` as a host with IPv4 alone sees it. `test` has the servers `a.test`,
/// with both families, and `b.test`, with the addresses `of_b`.
async fn list_of(of_b: &[IpAddr]) -> ParentServers {
    let of_a = [ip(2), six(2).ip()].map(|at| address("a.test", at));
    let root = serves(
        vec![ns(".", "r.test")],
        vec![ns("test", "a.test"), of_a[0].clone()],
    );
    let mut records = vec![
        ns("test", "a.test"),
        ns("test", "b.test"),
        address("r.test", ip(1)),
        address("r.test", six(1).ip()),
    ];
    records.extend(of_a);
    records.extend(of_b.iter().map(|at| address("b.test", *at)));
    let (root, test) = (root.await, serves(records, Vec::new()).await);
    let walk = Iteration::new(
        UpstreamClient::new().with_timeout(Duration::from_secs(5)),
        Arc::new(Delegations::default()),
        Limits::default(),
    )
    .with_hints(vec![ip(1)])
    .with_family(Family::Disabled)
    .with_route(ip(1), root)
    .with_route(ip(2), test)
    .with_route(ip(3), test);
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let budget = LookBudget::new(1_000);
    let apex = name("example.test");
    let list = walk.parent_servers(&apex, &budget, deadline);
    list.await.unwrap()
}

/// Each server of the parent has an IPv4 address, or one of them has IPv6 alone. The first list is whole.
/// The second one lacks a server that can name one more server of the zone, so the change of the KSK
/// waits until a person speaks for the parent.
/// Breaks: a server with no address to ask has no address. The statement counts for no gap.
#[tokio::test]
async fn a_host_with_ipv4_alone_ends_a_change_of_the_ksk() {
    let own = version();
    let file = file(
        KeyMode::KskZsk,
        &[(Ksk, Active), (Ksk, Incoming), (Zsk, Active)],
    );
    let all = keys(&file);
    for (of_b, expected) in [
        (&[ip(3), six(3).ip()][..], Naming::Whole),
        (&[six(3).ip()], Naming::Unreached),
    ] {
        let parent = list_of(of_b).await;
        assert_eq!(parent.zone, name("test"));
        let replies: Vec<_> = (parent.addresses().into_iter())
            .map(|address| ParentReply {
                address,
                ..refers(0, &["ns.test"], &[])
            })
            .collect();
        let naming = naming(&parent, &replies);
        assert_eq!(naming, expected, "{parent:?}");

        let sources = ServerSources {
            parent: ParentSource::Asked {
                replies: &replies,
                naming,
                is_ended: true,
            },
            ..sources(&own, &replies)
        };
        let list = sources.listed(&names(1, 1), &found(&[&[1]]));
        let current = ServerReply {
            keys: KeysReply::Set(by(all.clone(), &all[..2], true)),
            ..reply(&all, 20, &all[2..])
        };
        let zone = list.seen(vec![current], &file);
        // No server of the parent said anything of the DS, and the words below do not ask for it.
        let parent = ParentSeen {
            now: SeenServers {
                is_listed: true,
                is_ended: true,
                servers: Vec::new(),
            },
            largest_ttl: None,
            is_ttl_unknown: false,
        };
        let judge = |stated: &[RolloverStatement]| {
            let facts = RolloverFacts {
                file: &file,
                brought: Some(Serial::new(20)),
                goal: Some(RolloverGoal {
                    choice: RolloverChoice::Finish,
                    number: 1,
                }),
                zone: &zone,
                parent: &parent,
                stated,
                ready: first_ds_key(&file).ok(),
                is_new_zsk_unused: false,
                lengths: Lengths::default(),
            };
            let judged = judge_rollover(&facts).unwrap();
            let need = judged
                .needs()
                .iter()
                .find(|need| need.kind() == WaitKind::Dnskey);
            let need = need.unwrap();
            (need.word(), need.about())
        };
        let (word, about) = judge(&[]);
        assert_eq!(
            word == Word::Confirms,
            expected == Naming::Whole,
            "{word:?}"
        );
        for names_servers in [false, true] {
            let fact = StatedFact::ParentNamesStayingKeyAlone { names_servers };
            let (word, _) = judge(&[RolloverStatement { about, fact }]);
            let confirms = names_servers || expected == Naming::Whole;
            assert_eq!(
                word == Word::Confirms,
                confirms,
                "{names_servers}: {word:?}"
            );
        }
    }
}
