//! The walk from the root and the names of the `[[forward]]` entries: it asks the public tree about
//! no such name, and it stops at an alias into one.
//!
//! The public tree of the fixture has a root at `ip(1)`, a server of `example` at `ip(2)` and a
//! public server of `corp.test` at `ip(5)`. Each notes every question it hears, so a test counts
//! the questions at or below the name of a forward.

use std::sync::Mutex;

use super::*;
use crate::chase::testing::Signed;

/// The questions that a fake server heard, in order, as [`asked`] gives them.
type Heard = Arc<Mutex<Vec<(String, RecordType)>>>;

/// How many questions of `heard` are at or below `suffix`.
fn below(heard: &Heard, suffix: &str) -> usize {
    let suffix = name(suffix);
    heard
        .lock()
        .unwrap()
        .iter()
        .filter(|(qname, _)| Name::from_text(qname).is_some_and(|at| at.is_subdomain_of(&suffix)))
        .count()
}

/// A server that notes each question in a log of its own and answers from `table`.
async fn noting(table: Box<Table>) -> (FakeServer, Heard) {
    let heard: Heard = Arc::default();
    let noted = Arc::clone(&heard);
    let server = FakeServer::serve(Box::new(move |query| {
        noted.lock().unwrap().push(asked(query));
        table(query)
    }))
    .await;
    (server, heard)
}

/// The public tree: a root that refers `example` and `corp.test`, a server of `example`, and a
/// public server of `corp.test` that answers every name with `6.6.6.6`, the data that the forward
/// answers in its place.
struct Public {
    root: (FakeServer, Heard),
    example: (FakeServer, Heard),
    corp: (FakeServer, Heard),
}

impl Public {
    async fn new() -> Self {
        let root = noting(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match name(&qname).is_subdomain_of(&name("corp.test")) {
                true => referral(query, "corp.test", &[("ns.corp.test", Some(ip(5)))]),
                false => referral(query, "example", &[("ns1.example", Some(ip(2)))]),
            })
        }))
        .await;
        let example = noting(Box::new(|query| {
            Some(match asked(query) {
                (qname, _) if qname == "www.example" => {
                    answer(query, vec![cname("www.example", "host.corp.test")])
                }
                (qname, _) if qname == "dsalias.example" => {
                    answer(query, vec![cname("dsalias.example", "corp.test")])
                }
                (qname, _) if qname == "in.example" => answer(
                    query,
                    vec![
                        cname("in.example", "x.fw.example"),
                        a("x.fw.example", Ipv4Addr::new(6, 6, 6, 6)),
                    ],
                ),
                (qname, _) if qname == "plain.example" => answer(
                    query,
                    vec![
                        cname("plain.example", "cdn.example"),
                        a("cdn.example", ip(9)),
                    ],
                ),
                _ => nxdomain(query, "example"),
            })
        }))
        .await;
        let corp = noting(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(answer(query, vec![a(&qname, Ipv4Addr::new(6, 6, 6, 6))]))
        }))
        .await;
        Self {
            root,
            example,
            corp,
        }
    }

    /// A walk of this tree with `forwarded` as the suffixes of the forwards.
    fn namespace(&self, forwarded: &[&str]) -> Namespace {
        let mut namespace = Namespace::new(
            &[
                (ip(1), &self.root.0),
                (ip(2), &self.example.0),
                (ip(5), &self.corp.0),
            ],
            Limits::default(),
        );
        namespace.iteration = namespace
            .iteration
            .with_forwarded(forwarded.iter().map(|text| name(text)).collect());
        namespace
    }

    /// How many questions at or below `suffix` the public servers heard, all three together.
    fn heard_below(&self, suffix: &str) -> usize {
        [&self.root.1, &self.example.1, &self.corp.1]
            .into_iter()
            .map(|heard| below(heard, suffix))
            .sum()
    }
}

fn request(qname: &str, qtype: RecordType) -> Request<'static> {
    Request::new(Question {
        name: name(qname),
        qtype,
        qclass: Class::IN,
    })
}

async fn resolved(namespace: &Namespace, qname: &str) -> Result<Walked, IterationError> {
    let deadline = Instant::now() + Duration::from_secs(3);
    namespace
        .iteration
        .resolve(&request(qname, RecordType::A), deadline)
        .await
}

/// An alias into a name of a forward ends the walk: the reply is NOERROR with the alias alone, the
/// walk says where it stopped, and no public server hears the name. The same holds for a target
/// inside the zone asked, whose data in the same reply is not read. A name that no forward owns
/// walks on, and with no forward the public tree answers the target. Break: drop the hand-off after
/// the inner loop of `walk`, so the walk asks the root for the target.
#[tokio::test]
async fn the_walk_stops_at_an_alias_into_a_forward() {
    let public = Public::new().await;
    let namespace = public.namespace(&["corp.test", "fw.example"]);

    let walked = resolved(&namespace, "www.example").await.unwrap();
    assert_eq!(walked.reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        walked.reply.answers,
        vec![cname("www.example", "host.corp.test")]
    );
    assert_eq!(walked.handed_to(), Some(&name("host.corp.test")));
    assert_eq!(public.heard_below("corp.test"), 0);

    let inside = resolved(&namespace, "in.example").await.unwrap();
    assert_eq!(
        inside.reply.answers,
        vec![cname("in.example", "x.fw.example")]
    );
    assert_eq!(inside.handed_to(), Some(&name("x.fw.example")));
    assert_eq!(public.heard_below("fw.example"), 0);

    let plain = resolved(&namespace, "plain.example").await.unwrap();
    assert_eq!(plain.handed_to(), None);
    assert_eq!(plain.reply.answers.len(), 2, "{:?}", plain.reply.answers);

    // The control: with no forward the walk asks the public server of `corp.test`.
    let open = public.namespace(&[]);
    let walked = resolved(&open, "www.example").await.unwrap();
    assert_eq!(walked.handed_to(), None);
    assert_eq!(walked.reply.answers.len(), 2, "{:?}", walked.reply.answers);
    assert!(public.heard_below("corp.test") > 0);
}

/// A walk whose own name is a name of a forward asks nobody, the root included, and ends with
/// `PrivateName`, which is no failure of the network. Break: drop the check at the entry of `walk`.
#[tokio::test]
async fn a_walk_that_starts_at_an_owned_name_asks_nobody() {
    let public = Public::new().await;
    let namespace = public.namespace(&["corp.test"]);
    let error = resolved(&namespace, "x.corp.test").await.unwrap_err();
    assert!(
        matches!(&error, IterationError::PrivateName { private } if *private == name("corp.test")),
        "{error:?}"
    );
    assert!(!error.is_network());
    assert_eq!(public.root.0.queries() + public.corp.0.queries(), 0);
}

/// A DS question whose alias leads to exactly the suffix of a forward stops there, as every other
/// type does: the exception of a chain question does not reach a name an alias led to. The walk
/// hands off at the suffix with the alias, and no public server hears the suffix. Break: drop the
/// hand-off after the inner loop of `walk`, and the walk fails with `PrivateName` at the suffix.
#[tokio::test]
async fn a_ds_question_through_an_alias_to_a_suffix_restarts_there() {
    let public = Public::new().await;
    let namespace = public.namespace(&["corp.test"]);
    let deadline = Instant::now() + Duration::from_secs(3);
    let walked = namespace
        .iteration
        .resolve(&request("dsalias.example", RecordType::DS), deadline)
        .await
        .unwrap();
    assert_eq!(walked.handed_to(), Some(&name("corp.test")));
    assert_eq!(walked.reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        walked.reply.answers,
        vec![cname("dsalias.example", "corp.test")]
    );
    assert_eq!(public.heard_below("corp.test"), 0);
}

/// A zone whose one server is named under a forward, with no glue, is not reachable: the address
/// of that server is not looked up in the public tree, so no public server hears its name. Break:
/// clear the suffixes of the walk for the nested lookup in `look_up`, and the root hears
/// `ns.corp.test`.
#[tokio::test]
async fn a_name_server_under_a_forward_is_not_looked_up() {
    let (root, heard) = noting(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match name(&qname).is_subdomain_of(&name("corp.test")) {
            true => referral(query, "corp.test", &[("ns.corp.test", Some(ip(5)))]),
            false => referral(query, "example", &[("ns.corp.test", None)]),
        })
    }))
    .await;
    let corp = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(answer(query, vec![a(&qname, ip(2))]))
    }))
    .await;
    let mut namespace = Namespace::new(&[(ip(1), &root), (ip(5), &corp)], Limits::default());
    namespace.iteration = namespace.iteration.with_forwarded(vec![name("corp.test")]);

    let failed = resolved(&namespace, "www.example").await;
    assert!(failed.is_err(), "{failed:?}");
    assert_eq!(below(&heard, "corp.test"), 0, "{:?}", heard.lock().unwrap());
    assert_eq!(corp.queries(), 0);
}

/// The DS question at the suffix of a forward that a forwarding driver sends to the walk as a
/// chain question goes to the parent zone, where the DS records live. The same question as an
/// ordinary resolution is refused, and so is the chain question of a name below the suffix, and
/// the one at a suffix that another forward owns from above. None of them reaches a server.
/// Breaks: no exception at the entry (the first fails). The exception without the mark of the
/// chain fetch (the ordinary one is asked). The exception without the rule of the name above (the
/// nested one is asked).
#[tokio::test]
async fn the_ds_chain_question_at_a_suffix_goes_to_the_parent() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(query, "example", &[("ns1.example", Some(ip(2)))]))
    }))
    .await;
    let (example, example_heard) = noting(Box::new(|query| {
        Some(match asked(query) {
            (qname, RecordType::DS) if qname == "corp.example" => {
                let ds = Signed::new("corp.example").ds();
                answer(query, vec![ds])
            }
            _ => nxdomain(query, "example"),
        })
    }))
    .await;
    let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &example)], Limits::default());
    namespace.iteration = namespace
        .iteration
        .with_forwarded(vec![name("corp.example"), name("in.corp.example")]);
    let deadline = Instant::now() + Duration::from_secs(3);
    let unjudged = |qname: &str| {
        let request = Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..request(qname, RecordType::DS)
        };
        let iteration = &namespace.iteration;
        async move {
            iteration
                .resolve_unjudged(&request, deadline, &Offer::default(), &mut Path::off())
                .await
        }
    };

    let (reply, _) = unjudged("corp.example").await.unwrap();
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(reply.answers.len(), 1, "{:?}", reply.answers);
    assert_eq!(below(&example_heard, "corp.example"), 1, "the parent alone");
    let asked_before = root.queries() + example.queries();

    let ordinary = namespace
        .iteration
        .resolve(&request("corp.example", RecordType::DS), deadline)
        .await;
    assert!(
        matches!(ordinary, Err(IterationError::PrivateName { .. })),
        "{ordinary:?}"
    );
    for qname in ["x.corp.example", "in.corp.example"] {
        let refused = unjudged(qname).await;
        assert!(
            matches!(refused, Err(IterationError::PrivateName { .. })),
            "{qname}: {refused:?}"
        );
    }
    assert_eq!(root.queries() + example.queries(), asked_before);
}

/// A walk bound to a stub drops the suffixes, so a stub keeps its own rule, and the ordinary route
/// of a stub keeps them. Break: keep the suffixes in `bound_to`.
#[test]
fn a_stub_walk_keeps_its_rule() {
    let client = UpstreamClient::new();
    let iteration = Iteration::new(client, Arc::default(), Limits::default())
        .with_forwarded(vec![name("corp.test")]);
    let start = crate::stub::StubStart::new(
        name("stub.test"),
        vec![(name("ns.stub.test"), vec![IpAddr::V4(ip(7))])],
    )
    .expect("a start");
    let bound = iteration.bound_to(Arc::new(start), Arc::default(), None);
    assert!(bound.forwarded.is_empty());
    let fenced = iteration.fenced(Arc::from(vec![name("stub.test")]));
    assert_eq!(&*fenced.forwarded, &[name("corp.test")]);
}

/// The reply that a hedge reads for its race says the same as the walk reads: an alias into the
/// name of a forward, with a crowded name past it, is useful, because nothing past the cut is read.
/// With no forward the same reply is unwalkable, so it wins no race. Break: read `unwalkable` with
/// no suffixes in `useful`.
#[tokio::test]
async fn a_hedge_takes_the_reply_with_an_alias_into_a_forward() {
    let iteration = Iteration::new(UpstreamClient::new(), Arc::default(), Limits::default())
        .with_forwarded(vec![name("fw.example")]);
    let open = Iteration::new(UpstreamClient::new(), Arc::default(), Limits::default());
    let asking = request("www.example", RecordType::A);
    let zone = name("example");
    let query = Message::query(1, Opcode::QUERY, asking.question.clone());
    let reply = answer(
        &query,
        vec![
            cname("www.example", "x.fw.example"),
            cname("x.fw.example", "a.example"),
            a("x.fw.example", Ipv4Addr::new(192, 0, 2, 1)),
        ],
    );
    let sent = Outgoing {
        asking: &asking,
        asked: Asked {
            name: &asking.question.name,
            qtype: RecordType::A,
            zone: &zone,
            query: Query::Whole,
        },
        query: Query::Whole,
        on_mismatch: OnMismatch::MoveOn,
        deadline: Instant::now() + Duration::from_secs(1),
    };
    let reply = Ok(reply);
    assert!(useful(&reply, &sent, &iteration));
    assert!(!useful(&reply, &sent, &open), "the control");
}

/// A signed zone of the public tree, `example`, under a signed root, whose `nta.example` and
/// `www.example` are signed aliases into `host.corp.test`, and whose server answers each name at
/// or below `b.example` with a signed DNAME of the apex onto `corp.test`. Its server answers the
/// keys of the zone where `keys` says so, and is silent to them where it does not.
async fn signed_alias(keys: bool) -> (FakeServer, (FakeServer, Heard), Namespace) {
    let root_zone = Signed::around_now(".");
    let example = Signed::around_now("example");
    let root_keys = root_zone.key_set();
    let ds = root_zone.sign(vec![example.ds()]);
    let root = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
            _ => {
                let mut message = referral(query, "example", &[("ns1.example", Some(ip(2)))]);
                message.authorities.extend(ds.clone());
                message
            }
        })
    }))
    .await;
    let zone_keys = example.key_set();
    let nta = example.sign(vec![cname("nta.example", "host.corp.test")]);
    let www = example.sign(vec![cname("www.example", "host.corp.test")]);
    let rewrite = example.sign(vec![dname("example", "corp.test")]);
    let server = noting(Box::new(move |query| match asked(query) {
        (qname, RecordType::DNSKEY) if qname == "example" => {
            keys.then(|| answer(query, zone_keys.clone()))
        }
        (qname, _) if qname == "b.example" || qname.ends_with(".b.example") => {
            Some(answer(query, rewrite.clone()))
        }
        (qname, _) if qname == "nta.example" => Some(answer(query, nta.clone())),
        (qname, _) if qname == "www.example" => Some(answer(query, www.clone())),
        _ => Some(nxdomain(query, "example")),
    }))
    .await;
    let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &server.0)], Limits::default());
    namespace.iteration = namespace
        .iteration
        .with_validator(validator(root_zone.anchor()))
        .with_forwarded(vec![name("corp.test")]);
    (root, server, namespace)
}

/// The probe of a name of a forward asks nobody and gives no state, so the anchor never lifts on
/// the public tree. Break: drop the check at the top of `probe`, and the probe asks the servers of
/// the closest zone, the root.
#[tokio::test]
async fn a_probe_of_an_owned_name_asks_nobody() {
    let public = Public::new().await;
    let mut namespace = public.namespace(&["corp.test"]);
    namespace.iteration = namespace
        .iteration
        .with_validator(validator(Signed::around_now(".").anchor()));
    let deadline = Instant::now() + Duration::from_secs(3);
    let states = namespace
        .iteration
        .probe(&name("x.corp.test"), deadline)
        .await;
    assert_eq!(states, vec![None]);
    assert_eq!(public.root.0.queries() + public.corp.0.queries(), 0);
}

/// A probe whose SOA question meets a signed alias into the name of a forward gives no state: the
/// first walk stops there, and the probe asks no server of the zone after it. Break: read on past
/// a handed first walk in `probe`, and the probe gives the Secure state of the alias.
#[tokio::test]
async fn a_probe_reads_no_state_from_a_handed_walk() {
    let (_root, _server, namespace) = signed_alias(true).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    let states = namespace
        .iteration
        .probe(&name("nta.example"), deadline)
        .await;
    assert_eq!(states, vec![None]);
}

/// The reply of one server to a probe, a signed alias into the name of a forward, gives no state.
/// Break: judge the step in `probe_chase` as `chase_of_step` does, and the state is Secure.
#[tokio::test]
async fn a_server_probe_of_a_handed_alias_gives_no_state() {
    let (_root, _server, namespace) = signed_alias(true).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    // A walk puts the zone in the store, whatever it answers.
    let _ = resolved(&namespace, "plain.example").await;
    let (zone, addresses) = namespace
        .iteration
        .probed_servers(&name("nta.example"))
        .expect("the zone is in the store");
    let request = Request {
        dnssec_ok: true,
        ..request("nta.example", RecordType::SOA)
    };
    let state = namespace
        .iteration
        .probe_at(&zone, &request, addresses[0], deadline)
        .await;
    assert_eq!(state, None);
}

/// An RRSIG question cut at the name of a forward judges no alias, so a key of the zone that never
/// comes does not end the walk before its hand-off: NOERROR, the signed alias, the mark, an
/// Unchecked verdict, and no question for the keys. Through `resolve_offering` and through
/// `resolve_sharing`. Break: judge the restart of an RRSIG question in the loop of `walk`, and the
/// walk asks for the keys and fails.
#[tokio::test]
async fn an_rrsig_question_cut_at_a_forward_judges_no_alias() {
    let (_root, (_server, heard), namespace) = signed_alias(false).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    let asking = Request {
        dnssec_ok: true,
        ..request("www.example", RecordType::RRSIG)
    };
    let offered = namespace
        .iteration
        .resolve_offering(&asking, deadline, &Offer::default(), &mut Path::off())
        .await;
    let (shared, _) = namespace
        .iteration
        .resolve_sharing(
            &asking,
            deadline,
            Share::default(),
            &Offer::default(),
            &mut Path::off(),
        )
        .await;
    for (how, walked) in [("offering", offered), ("sharing", shared)] {
        let walked = walked.unwrap_or_else(|error| panic!("{how}: {error}"));
        assert_eq!(walked.reply.rcode(), Rcode::NOERROR, "{how}");
        assert_eq!(
            walked.reply.answers.len(),
            2,
            "{how}: the alias and its signature"
        );
        assert_eq!(walked.handed_to(), Some(&name("host.corp.test")), "{how}");
        assert_eq!(
            walked.verdict.map(|verdict| verdict.validation),
            Some(Validation::Unchecked),
            "{how}"
        );
    }
    let keys = heard
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, qtype)| *qtype == RecordType::DNSKEY)
        .count();
    assert_eq!(keys, 0);
}

/// The same holds for the DNAME that a shortened query meets: an RRSIG question rewritten into the
/// name of a forward judges no DNAME, and the walk hands off with the DNAME and its CNAME. Break:
/// judge the rewrite of an RRSIG question in the shortened arm of `walk`.
#[tokio::test]
async fn an_rrsig_question_rewritten_into_a_forward_judges_no_dname() {
    let (_root, (_server, heard), mut namespace) = signed_alias(false).await;
    namespace.iteration = namespace
        .iteration
        .with_minimiser(Minimiser::new(Mode::Strict));
    let deadline = Instant::now() + Duration::from_secs(3);
    let asking = Request {
        dnssec_ok: true,
        ..request("a.b.example", RecordType::RRSIG)
    };
    let walked = namespace
        .iteration
        .resolve_offering(&asking, deadline, &Offer::default(), &mut Path::off())
        .await
        .unwrap();
    assert_eq!(walked.reply.rcode(), Rcode::NOERROR);
    assert_eq!(walked.handed_to(), Some(&name("a.b.corp.test")));
    let keys = heard
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, qtype)| *qtype == RecordType::DNSKEY)
        .count();
    assert_eq!(keys, 0);
}

/// Two signed zones under a signed root: `two.other` is a signed alias into `www.example`, and
/// `www.example` a signed alias into `host.corp.test`, the name of a forward. The server of
/// `other` answers the keys of its zone where `keys` says so, and is silent to them where it does
/// not.
async fn two_zones(keys: bool) -> (Vec<FakeServer>, Namespace) {
    let root_zone = Signed::around_now(".");
    let example = Signed::around_now("example");
    let other = Signed::around_now("other");
    let root_keys = root_zone.key_set();
    let example_ds = root_zone.sign(vec![example.ds()]);
    let other_ds = root_zone.sign(vec![other.ds()]);
    let root = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
            (qname, _) if qname == "other" || qname.ends_with(".other") => {
                let mut message = referral(query, "other", &[("ns1.other", Some(ip(3)))]);
                message.authorities.extend(other_ds.clone());
                message
            }
            _ => {
                let mut message = referral(query, "example", &[("ns1.example", Some(ip(2)))]);
                message.authorities.extend(example_ds.clone());
                message
            }
        })
    }))
    .await;
    let example_keys = example.key_set();
    let www = example.sign(vec![cname("www.example", "host.corp.test")]);
    let example_server = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname == "example" => {
                answer(query, example_keys.clone())
            }
            (qname, _) if qname == "www.example" => answer(query, www.clone()),
            _ => nxdomain(query, "example"),
        })
    }))
    .await;
    let other_keys = other.key_set();
    let two = other.sign(vec![cname("two.other", "www.example")]);
    let other_server = FakeServer::serve(Box::new(move |query| match asked(query) {
        (qname, RecordType::DNSKEY) if qname == "other" => {
            keys.then(|| answer(query, other_keys.clone()))
        }
        (qname, _) if qname == "two.other" => Some(answer(query, two.clone())),
        _ => Some(nxdomain(query, "other")),
    }))
    .await;
    let mut namespace = Namespace::new(
        &[
            (ip(1), &root),
            (ip(2), &example_server),
            (ip(3), &other_server),
        ],
        Limits::default(),
    );
    namespace.iteration = namespace
        .iteration
        .with_validator(validator(root_zone.anchor()))
        .with_forwarded(vec![name("corp.test")]);
    (vec![root, example_server, other_server], namespace)
}

/// The RRSIG question for `two.other`, through `resolve_offering` and through `resolve_sharing`.
async fn rrsig_two_ways(
    namespace: &Namespace,
) -> [(&'static str, Result<Walked, IterationError>); 2] {
    let deadline = Instant::now() + Duration::from_secs(3);
    let asking = Request {
        dnssec_ok: true,
        ..request("two.other", RecordType::RRSIG)
    };
    let offered = namespace
        .iteration
        .resolve_offering(&asking, deadline, &Offer::default(), &mut Path::off())
        .await;
    let (shared, _) = namespace
        .iteration
        .resolve_sharing(
            &asking,
            deadline,
            Share::default(),
            &Offer::default(),
            &mut Path::off(),
        )
        .await;
    [("offering", offered), ("sharing", shared)]
}

/// An RRSIG question whose chain crosses a signed zone, `other`, before the cut: the alias
/// `two.other` into `www.example` is judged Secure, and the alias of `www.example` into the name
/// of a forward is not judged. The verdict is Unchecked, because the walk judged no set at the
/// stop, and a verdict over the rest says more than the walk checked. Through `resolve_offering`
/// and through `resolve_sharing`. Break: give a handed RRSIG walk the verdict of its sets in
/// `verdict_of`, and the verdict is Secure.
#[tokio::test]
async fn a_handed_rrsig_walk_is_unchecked_after_a_secure_alias() {
    let (_servers, namespace) = two_zones(true).await;
    for (how, walked) in rrsig_two_ways(&namespace).await {
        let walked = walked.unwrap_or_else(|error| panic!("{how}: {error}"));
        assert_eq!(walked.handed_to(), Some(&name("host.corp.test")), "{how}");
        assert_eq!(
            walked.reply.answers.len(),
            4,
            "{how}: two aliases and their signatures"
        );
        assert_eq!(
            walked.verdict.map(|verdict| verdict.validation),
            Some(Validation::Unchecked),
            "{how}"
        );
    }
}

/// The walk judges no alias of the reply that leads to the stop, but it judges an alias of an
/// earlier reply, as for every other type. So a key of `other` that never comes ends the walk
/// before it reaches the stop, as it does today. The control: with the keys, the walk hands off.
/// Break: judge no alias of any RRSIG question in the loop of `walk`, and the walk hands off.
#[tokio::test]
async fn an_rrsig_question_judges_an_alias_before_the_stopping_reply() {
    let (_servers, namespace) = two_zones(false).await;
    for (how, walked) in rrsig_two_ways(&namespace).await {
        assert!(
            walked.is_err(),
            "{how}: {:?}",
            walked.map(|walked| walked.reply)
        );
    }
}
