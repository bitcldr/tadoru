//! An alias whose server stops at it. A server of a zone may send a CNAME inside its own zone
//! alone, with no record of the target, no SOA and no referral. The walk asks for the target from
//! the closest delegation it knows, rather than reading the reply as a NODATA of the target. Found
//! on `outlook.cloud.microsoft`, whose signed zone answers so: the NODATA had no proof, and the
//! answer was SERVFAIL.

use super::*;

/// A root that refers every name to `example.com`, served at each address of `servers` in turn,
/// `ns1.example.com` first.
async fn root_of(servers: &[Ipv4Addr]) -> FakeServer {
    let glue: Vec<(String, Ipv4Addr)> = servers
        .iter()
        .enumerate()
        .map(|(at, address)| (format!("ns{}.example.com", at + 1), *address))
        .collect();
    FakeServer::serve(Box::new(move |query| {
        let servers: Vec<(&str, Option<Ipv4Addr>)> = glue
            .iter()
            .map(|(server, address)| (server.as_str(), Some(*address)))
            .collect();
        Some(referral(query, "example.com", &servers))
    }))
    .await
}

/// A server of `example.com` that stops at its own alias: `www` is an alias of `cdn` and comes
/// alone, and `cdn` holds an address.
fn stops_at_its_alias(query: &Message<'_>) -> Option<Message<'static>> {
    Some(match asked(query) {
        (qname, RecordType::A) if qname == "www.example.com" => {
            answer(query, vec![cname("www.example.com", "cdn.example.com")])
        }
        (qname, RecordType::A) if qname == "cdn.example.com" => {
            answer(query, vec![a("cdn.example.com", ip(9))])
        }
        _ => nxdomain(query, "example.com"),
    })
}

fn key(owner: &str) -> CacheKey {
    CacheKey::new(name(owner), Class::IN, Generation::INITIAL)
}

/// A cache that keeps a bare denial for a minute, so a false one would show.
fn keeping_bare_denials() -> Arc<Cache> {
    Arc::new(Cache::new(
        cache::TtlLimits {
            denial_without_soa: ttl(60),
            ..cache::TtlLimits::default()
        },
        cache::StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    ))
}

fn question(qname: &str) -> Question<'static> {
    Question {
        name: name(qname),
        qtype: RecordType::A,
        qclass: Class::IN,
    }
}

/// The state the pipeline writes one part of an answer with (`Answer::kept` in `pipeline`): the
/// part's own judged state and lifetime where the verdict judged it, else the state of the whole
/// answer with its least lifetime, and none for a Bogus answer or part. A Secure CNAME with no
/// signature is one a DNAME made, and is marked so. With no verdict, Unchecked.
fn kept_for(
    walked: &Walked,
    owner: &Name<'_>,
    rtype: Option<RecordType>,
    unsigned: bool,
) -> Option<Kept> {
    let Some(verdict) = &walked.verdict else {
        return Some(Kept::UNCHECKED);
    };
    let whole = verdict.validation.kept()?;
    let judged = verdict.sets.iter().find(|judged| {
        judged.owner == *owner && judged.class == Class::IN && judged.rtype == rtype
    });
    let (kept, ttl) = match judged {
        Some(judged) => (judged.validation.kept()?, judged.ttl),
        None => (
            whole,
            verdict.sets.iter().filter_map(|judged| judged.ttl).min(),
        ),
    };
    let kept = match ttl {
        Some(ttl) => kept.with_ttl(ttl),
        None => kept,
    };
    let synthesized = unsigned
        && rtype == Some(RecordType::CNAME)
        && kept.validation() == tadoru_core::Validation::Secure;
    Some(kept.with_synthesized(synthesized))
}

/// Write what the walk hands to the cache, as the pipeline writes it: the sets and the denial that
/// `Walked::cacheable` keeps, each under its own state ([`kept_for`]), and nothing of a Bogus one.
/// The pipeline's own code is out of reach of this crate, so this mirrors it. What this tests is
/// the hand-off and the rules of the cache.
pub(super) fn store(cache: &Cache, walked: &Walked, qname: &str) {
    let now = std::time::Instant::now();
    let question = Question {
        name: name(qname),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let cacheable = walked.cacheable(&question);
    for set in cacheable.sets {
        let unsigned = set.signatures().is_empty();
        if let Some(kept) = kept_for(walked, set.name(), Some(set.rtype()), unsigned) {
            cache.insert(Generation::INITIAL, set, kept, now);
        }
    }
    if let Some(denial) = &cacheable.denial
        && let Some(kept) = kept_for(walked, &denial.name, denial.rtype, false)
    {
        match denial.denial.soa {
            Some(_) => cache.deny(Generation::INITIAL, denial, kept, now),
            None => cache.insert_bare_denial(Generation::INITIAL, denial, kept, now),
        };
    }
}

/// The alias alone is not a NODATA of its target. The walk asks for the target, and the answer is
/// the alias and the address. What the walk hands to the cache, written as the pipeline writes it,
/// holds the address and denies neither name, with a cache that keeps a bare denial. Break: drop
/// the restart after an alias with no SOA in `Step::read`: the answer is the alias alone.
#[tokio::test]
async fn an_alias_the_server_does_not_chase_is_asked_again() {
    let root = root_of(&[ip(3)]).await;
    let zone = FakeServer::serve(Box::new(stops_at_its_alias)).await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &zone)], Limits::default());
    let cache = keeping_bare_denials();

    let first = walked(&namespace, "www.example.com").await;

    assert_eq!(first.reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        first.reply.answers,
        vec![
            cname("www.example.com", "cdn.example.com"),
            a("cdn.example.com", ip(9)),
        ]
    );
    assert_eq!(zone.queries(), 2, "the alias, then its target");
    assert!(
        first
            .cacheable(&question("www.example.com"))
            .denial
            .is_none()
    );
    store(&cache, &first, "www.example.com");
    let now = std::time::Instant::now();
    for owner in ["www.example.com", "cdn.example.com"] {
        assert!(cache.denial(&key(owner), now).is_none(), "{owner}");
        assert!(
            cache
                .get(&key(owner), RecordType::A, now)
                .is_none_or(|hit| !matches!(hit.value, tadoru_core::Value::NoRecordsOfThisType(_))),
            "{owner}"
        );
    }
    // The control: the writer stored what it was handed.
    assert!(
        cache
            .get(&key("cdn.example.com"), RecordType::A, now)
            .and_then(|hit| hit.set().cloned())
            .is_some(),
        "the address of the target"
    );
}

/// A target inside the zone by name can sit below a cut. A server that stops at the alias sends no
/// referral for it, and the walk asks the target of the zone, which refers it on. This is the
/// shape of `acdcatm.outlook.mira.tm.svc.cloud.microsoft`. Break: as above.
#[tokio::test]
async fn an_in_zone_alias_below_a_cut_is_asked_from_the_parent() {
    let root = root_of(&[ip(3)]).await;
    let zone = FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, _) if qname.ends_with("sub.example.com") => referral(
                query,
                "sub.example.com",
                &[("ns.sub.example.com", Some(ip(4)))],
            ),
            (qname, RecordType::A) if qname == "www.example.com" => answer(
                query,
                vec![cname("www.example.com", "host.sub.example.com")],
            ),
            _ => nxdomain(query, "example.com"),
        })
    }))
    .await;
    let sub = FakeServer::serve(Box::new(|query| {
        Some(answer(query, vec![a("host.sub.example.com", ip(9))]))
    }))
    .await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(3), &zone), (ip(4), &sub)],
        Limits::default(),
    );

    let first = walked(&namespace, "www.example.com").await;

    assert_eq!(
        first.reply.answers,
        vec![
            cname("www.example.com", "host.sub.example.com"),
            a("host.sub.example.com", ip(9)),
        ]
    );
}

/// A server that answers the target with the alias that led there says nothing of the target.
/// The walk asks the next server of the zone, and the answer is the address. With that server
/// alone, the walk fails rather than answering with the alias and no address. Break: read an alias
/// that leads nowhere as a NODATA in `Step::read`.
#[tokio::test]
async fn a_server_that_repeats_the_alias_is_passed_over() {
    let repeating = |query: &Message<'_>| {
        Some(match asked(query) {
            (_, RecordType::A) => answer(query, vec![cname("www.example.com", "cdn.example.com")]),
            _ => nxdomain(query, "example.com"),
        })
    };
    let root = root_of(&[ip(3), ip(4)]).await;
    let repeater = FakeServer::serve(Box::new(repeating)).await;
    let second = FakeServer::serve(Box::new(stops_at_its_alias)).await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(3), &repeater), (ip(4), &second)],
        Limits::default(),
    );
    // The first server leads, because it is the only one with no time measured.
    namespace.iteration.health.record(
        IpAddr::V4(ip(4)),
        Duration::from_millis(10),
        std::time::Instant::now(),
    );

    let first = walked(&namespace, "www.example.com").await;

    assert_eq!(
        first.reply.answers,
        vec![
            cname("www.example.com", "cdn.example.com"),
            a("cdn.example.com", ip(9)),
        ]
    );
    assert!(
        repeater.queries() >= 2,
        "the first server heard the target too"
    );

    let root = root_of(&[ip(3)]).await;
    let alone = FakeServer::serve(Box::new(repeating)).await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &alone)], Limits::default());
    let failed = namespace.resolve("www.example.com", RecordType::A).await;
    assert!(failed.is_err(), "{failed:?}");
}

/// An alias of an alias, each left open by its reply, ends as a loop. So does a chain through a
/// DNAME that comes back to the owner of a CNAME on the way, which is not the name asked. Break:
/// drop the check of a name passed in the walk.
#[tokio::test]
async fn an_alias_loop_left_open_by_each_reply_ends() {
    let root = root_of(&[ip(3)]).await;
    let zone = FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, RecordType::A) if qname == "a.example.com" => {
                answer(query, vec![cname("a.example.com", "b.example.com")])
            }
            (qname, RecordType::A) if qname == "b.example.com" => {
                answer(query, vec![cname("b.example.com", "a.example.com")])
            }
            (qname, RecordType::A) if qname == "x.example.com" => {
                answer(query, vec![cname("x.example.com", "b.d.example.com")])
            }
            (qname, RecordType::A) if qname == "b.d.example.com" => {
                answer(query, vec![dname("d.example.com", "e.example.com")])
            }
            (qname, RecordType::A) if qname == "b.e.example.com" => {
                answer(query, vec![cname("b.e.example.com", "b.d.example.com")])
            }
            _ => nxdomain(query, "example.com"),
        })
    }))
    .await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &zone)], Limits::default());

    for asked in ["a.example.com", "x.example.com"] {
        let error = namespace
            .resolve(asked, RecordType::A)
            .await
            .expect_err("a loop");
        assert!(
            matches!(error, IterationError::AliasLoop),
            "{asked}: {error:?}"
        );
    }
}

/// A server that leaves every alias open and names a new target each time ends at the bound on
/// aliases, with shortened names and without, and spends no more than the bound on queries. The
/// walk with shortened names lends a cache, which holds the NODATA of each name on the way down:
/// without one, every restart asks the same shortened names again, and the allowance of three
/// queries per address and question ends the walk first. Break: stop charging the aliases of a
/// restart against the bound.
#[tokio::test]
async fn a_chain_of_fresh_targets_ends_at_the_bound() {
    for mode in [Mode::Off, Mode::Relaxed] {
        let root = root_of(&[ip(3)]).await;
        let zone = FakeServer::serve(Box::new(|query| {
            let (qname, qtype) = asked(query);
            let hop = qname
                .strip_suffix(".a.b.example.com")
                .and_then(|label| label.strip_prefix('h'))
                .and_then(|number| number.parse::<u32>().ok());
            Some(match (hop, qtype) {
                (Some(hop), RecordType::A) => answer(
                    query,
                    vec![cname(&qname, &format!("h{}.a.b.example.com", hop + 1))],
                ),
                // An empty non-terminal on the way down.
                _ => {
                    let mut empty = reply(query, true);
                    empty.authorities.push(soa("example.com"));
                    empty
                }
            })
        }))
        .await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &zone)], Limits::default());
        let iteration = namespace.iteration.with_minimiser(Minimiser::new(mode));
        let namespace = Namespace {
            iteration: match mode {
                Mode::Off => iteration,
                _ => iteration.caching(keeping_bare_denials(), Generation::INITIAL),
            },
        };

        let error = namespace
            .resolve("h0.a.b.example.com", RecordType::A)
            .await
            .expect_err("past the bound");

        assert!(
            matches!(error, IterationError::Spent(Bound::Aliases)),
            "{mode:?}: {error:?}"
        );
        let most = Limits::default().aliases as usize + 3;
        assert!(
            zone.queries() <= most,
            "{mode:?}: {} queries",
            zone.queries()
        );
    }
}

/// A walk with shortened names and no cache, as a probe walks, asks the same shortened name again
/// at each restart into one zone. The allowance of three queries per address and question then ends
/// the third restart before the alias bound: two open aliases resolve, three do not. This holds the
/// limit as it stands (`01-iterative-resolution.md`), so a change to it shows here.
#[tokio::test]
async fn without_a_cache_the_allowance_ends_the_third_restart() {
    for (end, resolves) in [(2_u32, true), (3, false)] {
        let root = root_of(&[ip(3)]).await;
        let zone = FakeServer::serve(Box::new(move |query| {
            let (qname, qtype) = asked(query);
            let hop = qname
                .strip_suffix(".a.b.example.com")
                .and_then(|label| label.strip_prefix('h'))
                .and_then(|number| number.parse::<u32>().ok());
            Some(match (hop, qtype) {
                (Some(hop), RecordType::A) if hop == end => answer(query, vec![a(&qname, ip(9))]),
                (Some(hop), RecordType::A) => answer(
                    query,
                    vec![cname(&qname, &format!("h{}.a.b.example.com", hop + 1))],
                ),
                _ => {
                    let mut empty = reply(query, true);
                    empty.authorities.push(soa("example.com"));
                    empty
                }
            })
        }))
        .await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &zone)], Limits::default());
        let namespace = Namespace {
            iteration: namespace
                .iteration
                .with_minimiser(Minimiser::new(Mode::Relaxed)),
        };
        let result = namespace.resolve("h0.a.b.example.com", RecordType::A).await;
        match resolves {
            true => assert_eq!(result.expect("resolves").answers.len(), 3),
            false => assert!(
                matches!(result, Err(IterationError::Unresolvable { .. })),
                "{result:?}"
            ),
        }
    }
}
