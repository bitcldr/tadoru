//! Trust across a restart at an alias that its server left open. The walk asks for the target
//! again, and what it judged of the alias stays in the verdict: a Bogus alias stays Bogus whatever
//! the target is, an alias that a wildcard made needs its proof, and a DNAME keeps its state. The
//! plan pass of the restart asked for each of these. The signed world here serves
//! `alias_denial` too.

use super::alias::store;
use super::*;
use crate::chase::testing::Signed;
use tadoru_core::{Fault, Validation};

/// What the server of `example` sends for one name: the answer and authority sections, and the
/// code.
#[derive(Clone)]
pub(super) struct Said {
    pub(super) answers: Vec<Record<'static>>,
    pub(super) authorities: Vec<Record<'static>>,
    pub(super) rcode: Rcode,
}

impl Said {
    pub(super) fn answer(answers: Vec<Record<'static>>) -> Self {
        Self {
            answers,
            authorities: Vec::new(),
            rcode: Rcode::NOERROR,
        }
    }
}

/// A signed root and a signed `example`, and the walk that validates with the root's key.
pub(super) struct World {
    root: Signed,
    pub(super) example: Signed,
}

impl World {
    pub(super) fn new() -> Self {
        Self {
            root: Signed::around_now("."),
            example: Signed::around_now("example"),
        }
    }

    /// The NSEC of `sub.example` in `example`, signed, which proves the child has no DS set.
    fn no_ds(&self) -> Vec<Record<'static>> {
        self.example
            .sign(vec![nsec("sub.example", "web.example", &[RecordType::NS])])
    }

    /// Servers of `example` at `ip(2)` and on, one per entry of `servers`, each answering from its
    /// table by name, and `sub.example` unsigned at `ip(9)` with an address for `host.sub.example`.
    /// The first server leads, because it is the only one with no time measured. `cache` is lent
    /// to the walk where given.
    pub(super) async fn serve(
        &self,
        servers: Vec<Vec<(&'static str, Said)>>,
        cache: Option<Arc<Cache>>,
    ) -> (Vec<FakeServer>, Namespace) {
        let addresses: Vec<Ipv4Addr> = (0..servers.len())
            .map(|at| ip(2 + u8::try_from(at).unwrap()))
            .collect();
        let glue: Vec<(String, Ipv4Addr)> = addresses
            .iter()
            .enumerate()
            .map(|(at, address)| (format!("ns{}.example", at + 1), *address))
            .collect();
        let root_keys = self.root.key_set();
        let ds = self.root.sign(vec![self.example.ds()]);
        let root = FakeServer::serve(Box::new(move |query| {
            Some(match asked(query) {
                (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
                _ => {
                    let servers: Vec<(&str, Option<Ipv4Addr>)> = glue
                        .iter()
                        .map(|(server, address)| (server.as_str(), Some(*address)))
                        .collect();
                    let mut message = referral(query, "example", &servers);
                    message.authorities.extend(ds.clone());
                    message
                }
            })
        }))
        .await;
        let mut zones = vec![root];
        for table in servers {
            let keys = self.example.key_set();
            let apex = self.example.sign(vec![soa("example")]);
            let no_ds = self.no_ds();
            zones.push(
                FakeServer::serve(Box::new(move |query| {
                    let (qname, qtype) = asked(query);
                    match (qname.as_str(), qtype) {
                        ("example", RecordType::DNSKEY) => {
                            return Some(answer(query, keys.clone()));
                        }
                        ("example", RecordType::SOA) => return Some(answer(query, apex.clone())),
                        _ => {}
                    }
                    if qname == "sub.example" && qtype == RecordType::DS {
                        let mut message = reply(query, true);
                        message.authorities = apex.clone();
                        message.authorities.extend(no_ds.clone());
                        return Some(message);
                    }
                    if qname.ends_with("sub.example") {
                        let mut message =
                            referral(query, "sub.example", &[("ns.sub.example", Some(ip(9)))]);
                        message.authorities.extend(no_ds.clone());
                        return Some(message);
                    }
                    let said = table
                        .iter()
                        .find(|(owner, _)| *owner == qname)
                        .map(|(_, said)| said.clone())
                        .unwrap_or(Said {
                            answers: Vec::new(),
                            authorities: apex.clone(),
                            rcode: Rcode::NXDOMAIN,
                        });
                    let mut message = reply(query, true);
                    message.set_rcode(said.rcode);
                    message.answers = said.answers;
                    message.authorities = said.authorities;
                    Some(message)
                }))
                .await,
            );
        }
        let sub = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("host.sub.example", ip(7))]))
        }))
        .await;
        let mut routes: Vec<(Ipv4Addr, &FakeServer)> = vec![(ip(1), &zones[0])];
        routes.extend(addresses.iter().copied().zip(zones[1..].iter()));
        routes.push((ip(9), &sub));
        let mut namespace = Namespace::new(&routes, Limits::default());
        for address in addresses.iter().skip(1) {
            namespace.iteration.health.record(
                IpAddr::V4(*address),
                Duration::from_millis(10),
                std::time::Instant::now(),
            );
        }
        namespace.iteration = namespace
            .iteration
            .with_validator(validator(self.root.anchor()));
        if let Some(cache) = cache {
            namespace.iteration = namespace.iteration.caching(cache, Generation::INITIAL);
        }
        zones.push(sub);
        (zones, namespace)
    }

    /// `web.example` signed, with its address.
    pub(super) fn web(&self) -> (&'static str, Said) {
        (
            "web.example",
            Said::answer(self.example.sign(vec![a("web.example", ip(5))])),
        )
    }
}

pub(super) fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    let mut all = types.to_vec();
    all.extend([RecordType::NSEC, RecordType::RRSIG]);
    Record::new(
        name(owner),
        Class::IN,
        ttl(300),
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name(next),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&all),
        }),
    )
}

pub(super) fn cache() -> Arc<Cache> {
    Arc::new(Cache::new(
        cache::TtlLimits {
            denial_without_soa: ttl(60),
            ..cache::TtlLimits::default()
        },
        cache::StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    ))
}

pub(super) fn key(owner: &str) -> CacheKey {
    CacheKey::new(name(owner), Class::IN, Generation::INITIAL)
}

/// An alias whose signature is missing or made by another key stays Bogus after the restart,
/// whether the target is Secure or under a child that the zone proves unsigned, and the cache gets
/// nothing of it. A signed alias is the control: the answer is Secure, or Insecure under the
/// unsigned child, and the cache then holds the alias as Secure in both, its own state, so
/// "nothing" means the writer refused it. Break: judge the alias of a restart with no validation.
#[tokio::test]
async fn a_bogus_alias_stays_bogus_after_the_restart() {
    let world = World::new();
    let impostor = Signed::around_now("example");
    for target in ["web.example", "host.sub.example"] {
        let rows = [
            (
                "signed",
                world.example.sign(vec![cname("www.example", target)]),
                true,
            ),
            ("unsigned", vec![cname("www.example", target)], false),
            (
                "another key",
                impostor.sign(vec![cname("www.example", target)]),
                false,
            ),
        ];
        for (row, link, good) in rows {
            let cache = cache();
            let (_servers, namespace) = world
                .serve(
                    vec![vec![("www.example", Said::answer(link)), world.web()]],
                    None,
                )
                .await;
            let walked = walked(&namespace, "www.example").await;
            store(&cache, &walked, "www.example");
            let validation = walked.verdict.expect("the walk validates").validation;
            let hit = cache.get(
                &key("www.example"),
                RecordType::CNAME,
                std::time::Instant::now(),
            );
            match good {
                true => {
                    let expected = match target {
                        "web.example" => validation == Validation::Secure,
                        _ => matches!(validation, Validation::Insecure(_)),
                    };
                    assert!(expected, "{target} {row}: {validation:?}");
                    let hit = hit.expect("the control stores the alias");
                    assert_eq!(hit.validation, Validation::Secure, "{target} {row}");
                }
                false => {
                    assert!(
                        matches!(validation, Validation::Bogus(_)),
                        "{target} {row}: {validation:?}"
                    );
                    assert!(hit.is_none(), "{target} {row}: {hit:?}");
                }
            }
        }
    }
}

/// An alias that a wildcard made comes with the proof that no closer name exists, and no SOA.
/// The walk asks for the target, and the alias is Secure only with that proof, signed by the zone.
/// Break: read an NSEC beside the alias as a NODATA of the target in `Step::read`.
#[tokio::test]
async fn a_wildcard_alias_is_secure_only_with_its_proof() {
    let world = World::new();
    let impostor = Signed::around_now("example");
    let expanded: Vec<Record<'static>> = world
        .example
        .sign(vec![cname("*.example", "web.example")])
        .into_iter()
        .map(|mut record| {
            record.name = name("x.example");
            record
        })
        .collect();
    // `web.example` is the last name, so its NSEC covers `x.example`.
    let covering = nsec("web.example", "example", &[RecordType::A]);
    let rows = [
        ("proved", world.example.sign(vec![covering.clone()]), true),
        ("no proof", Vec::new(), false),
        ("another key", impostor.sign(vec![covering]), false),
    ];
    for (row, proof, good) in rows {
        let said = Said {
            answers: expanded.clone(),
            authorities: proof,
            rcode: Rcode::NOERROR,
        };
        let (_servers, namespace) = world
            .serve(vec![vec![("x.example", said), world.web()]], None)
            .await;
        let walked = walked(&namespace, "x.example").await;
        let validation = walked.verdict.expect("the walk validates").validation;
        match good {
            true => assert_eq!(validation, Validation::Secure, "{row}"),
            false => assert!(
                matches!(validation, Validation::Bogus(_)),
                "{row}: {validation:?}"
            ),
        }
    }
}

/// A signed DNAME inside the zone, sent alone, restarts at the rewritten name with the CNAME it
/// implies, which carries no signature of its own and takes the state of the DNAME. An unsigned
/// DNAME stays Bogus. Break: as for the alias.
#[tokio::test]
async fn a_dname_restart_keeps_the_state_of_the_dname() {
    let world = World::new();
    let rewrite = dname("old.example", "new.example");
    let rows = [
        ("signed", world.example.sign(vec![rewrite.clone()]), true),
        ("unsigned", vec![rewrite], false),
    ];
    for (row, said, good) in rows {
        let target = (
            "www.new.example",
            Said::answer(world.example.sign(vec![a("www.new.example", ip(5))])),
        );
        let (_servers, namespace) = world
            .serve(
                vec![vec![("www.old.example", Said::answer(said)), target]],
                None,
            )
            .await;
        let walked = walked(&namespace, "www.old.example").await;
        let validation = walked.verdict.expect("the walk validates").validation;
        match good {
            true => {
                assert_eq!(validation, Validation::Secure, "{row}");
                let types: Vec<RecordType> = walked
                    .reply
                    .answers
                    .iter()
                    .map(Record::record_type)
                    .filter(|rtype| *rtype != RecordType::RRSIG)
                    .collect();
                assert_eq!(types, [RecordType::DNAME, RecordType::CNAME, RecordType::A]);
            }
            false => assert!(
                matches!(validation, Validation::Bogus(_)),
                "{row}: {validation:?}"
            ),
        }
    }
}

/// An alias that comes without its signature is asked of one more server, and a server that
/// sends the signature makes it Secure. Where both lack it, it stays Bogus. Break: drop the second
/// question of `ask_again` for a restart.
#[tokio::test]
async fn a_missing_signature_is_asked_of_another_server() {
    let world = World::new();
    let signed = world
        .example
        .sign(vec![cname("www.example", "web.example")]);
    let stripped = vec![cname("www.example", "web.example")];
    for (row, second, expected) in [
        ("second signs", signed, Validation::Secure),
        (
            "both strip",
            stripped.clone(),
            Validation::Bogus(Fault::RrsigsMissing),
        ),
    ] {
        let (_servers, namespace) = world
            .serve(
                vec![
                    vec![("www.example", Said::answer(stripped.clone())), world.web()],
                    vec![("www.example", Said::answer(second)), world.web()],
                ],
                None,
            )
            .await;
        let walked = walked(&namespace, "www.example").await;
        assert_eq!(
            walked.verdict.expect("the walk validates").validation,
            expected,
            "{row}"
        );
    }
}
