//! An alias of the ordinary route whose answer carries data of a name that a `[[forward]]` owns.
//!
//! The forward answers that name, so nothing that the ordinary route said there reaches a client
//! or the cache, with validation on or off. `public` serves the public tree and is the ordinary
//! route, and `dc` serves `corp.test` and is its forward. `public` also holds a delegation of
//! `corp.test`, so it can sign data there under the public tree: a split view, which is the case
//! this rule is for.

use super::*;

/// A signed root, `example` on `public` and `corp.test` on `dc`, with each zone and the root.
fn zones() -> (Signed, Served, Served, Signed, Signed) {
    let root = Signed::around_now(".");
    let (public, dc) = (Served::at(60), Served::at(61));
    let corp = delegated(&root, &public, "corp.test", &[&dc]);
    let example = delegated(&root, &public, "example", &[&public]);
    (root, public, dc, corp, example)
}

/// `alias.example. CNAME www.corp.test.`, signed by `example`, and `target` behind it as `public`
/// gives it.
fn alias_with(example: &Signed, target: Vec<Record<'static>>) -> Vec<Record<'static>> {
    let mut chain = example.sign(vec![record(
        "alias.example",
        RData::Cname(name("www.corp.test")),
    )]);
    chain.extend(target);
    chain
}

fn alias_query(qtype: RecordType) -> Vec<u8> {
    query_with_dnssec_ok(b"\x05alias\x07example\x00", qtype)
}

/// The answer of `query` over TCP, which keeps every record of an answer of ANY.
async fn over_tcp(service: &DnsService, query: &[u8]) -> Message<'static> {
    let mut out = Vec::new();
    service
        .handle(query, context(Transport::Tcp), &mut out)
        .await;
    Message::parse(&out).expect("a response").into_owned()
}

/// The test of the line, with a target that `public` did not sign: under validation such an
/// answer read Bogus before, because `corp.test` is signed, and the client got SERVFAIL. The
/// target is not the ordinary route's to give, so it goes, and the forward's signed answer makes
/// both halves Secure. The same with CD set: the client reads the forward's target too, never
/// the one of `public`. Break: keep the rule of today in `Policy::exit_of`, an answered chain kept
/// whole, and the client gets SERVFAIL, or `BAD` with CD.
#[tokio::test]
async fn an_unsigned_target_of_the_ordinary_route_gives_way_to_the_forward() {
    let (root, public, dc, _corp, example) = zones();
    public.put(alias_with(
        &example,
        vec![record("www.corp.test", RData::A(BAD))],
    ));
    let service = forward_over(&root, &public, &dc).await;
    let want = [RData::Cname(name("www.corp.test")), RData::A(GOOD)];
    let answer = answer_from(&service, &alias_query(RecordType::A)).await;
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert_eq!(data_of(&answer), want);
    assert!(answer.flags.authentic_data(), "both halves Secure");
    let mut unchecked = alias_query(RecordType::A);
    unchecked[3] |= 0x10;
    let answer = answer_from(&service, &unchecked).await;
    assert_eq!(data_of(&answer), want, "with CD");
    assert_eq!(
        dc.heard("www.corp.test", RecordType::A),
        1,
        "the forward's part"
    );
}

/// A name that no forward owns keeps the target of the ordinary route, with the forward in
/// place: a signed public alias to a signed public target is one answer, cached, and the second
/// question asks nobody. Break: cut every chain of a server with a forward, and the second
/// question asks `public` again.
#[tokio::test]
async fn a_public_target_stays_with_the_ordinary_route() {
    let (root, public, dc, _corp, example) = zones();
    let mut chain = example.sign(vec![record(
        "alias.example",
        RData::Cname(name("www.example")),
    )]);
    chain.extend(example.sign(vec![record("www.example", RData::A(GOOD))]));
    public.put(chain);
    let service = forward_over(&root, &public, &dc).await;
    let want = [RData::Cname(name("www.example")), RData::A(GOOD)];
    for _ in 0..2 {
        let answer = answer_from(&service, &alias_query(RecordType::A)).await;
        assert_eq!(data_of(&answer), want);
        assert!(answer.flags.authentic_data());
    }
    assert_eq!(public.heard("alias.example", RecordType::A), 1, "cached");
    assert_eq!(dc.heard_under("corp.test"), 0);
}

/// The check of rebinding after the cut. The forward keeps the check. `public` volunteers a
/// private address at the forward's name. That address goes with the cut, and the forward
/// answers: its public address reaches the client, and a private address of its own is refused
/// by the check that the forward's own answer meets, so the client gets the alias alone with
/// SERVFAIL. The private address of `public` never reaches the client. Break: skip `DnsService::rebound`, and the forward's private address
/// reaches the client.
#[tokio::test]
async fn a_private_address_of_the_ordinary_route_goes_with_the_cut() {
    let private = std::net::Ipv4Addr::new(192, 168, 1, 5);
    for (own, rcode) in [(GOOD, Rcode::NOERROR), (private, Rcode::SERVFAIL)] {
        let (root, public, dc, corp, example) = zones();
        public.put(alias_with(
            &example,
            corp.sign(vec![record("www.corp.test", RData::A(private))]),
        ));
        dc.put(corp.sign(vec![record("www.corp.test", RData::A(own))]));
        let service = forward_over(&root, &public, &dc).await;
        let answer = answer_from(&service, &alias_query(RecordType::A)).await;
        assert_eq!(answer.rcode(), rcode, "{own}");
        match rcode {
            Rcode::NOERROR => assert_eq!(
                data_of(&answer),
                [RData::Cname(name("www.corp.test")), RData::A(GOOD)]
            ),
            _ => assert_eq!(
                data_of(&answer),
                [RData::Cname(name("www.corp.test"))],
                "the alias alone"
            ),
        }
        assert_eq!(dc.heard("www.corp.test", RecordType::A), 1, "{own}");
    }
}

/// A loop through the forward's name: `alias.example -> www.corp.test -> t.example ->
/// www.corp.test`. The client of the resolver takes such a chain, and the cache would keep its
/// links, `www.corp.test CNAME t.example` of `public` among them. The exit is read before the end
/// of the chain, so the loop is cut at the forward's name, nothing of it is cached, and the
/// forward answers. Then `public` answers `t.example` with `BAD`, which goes into the shared
/// part. A second question of the alias still gets the forward's target: no link of the loop is
/// in the cache to lead it to `BAD`. Break: read the end of the chain before the exit, and the
/// first answer is judged whole and cached, so the second one leads through `t.example` to
/// `BAD`, or fails.
#[tokio::test]
async fn a_loop_through_the_name_of_a_forward_is_cut_there() {
    let (root, public, dc, corp, example) = zones();
    let mut chain = alias_with(
        &example,
        corp.sign(vec![record(
            "www.corp.test",
            RData::Cname(name("t.example")),
        )]),
    );
    chain.extend(example.sign(vec![record(
        "t.example",
        RData::Cname(name("www.corp.test")),
    )]));
    public.put(chain);
    let service = forward_over(&root, &public, &dc).await;
    let want = [RData::Cname(name("www.corp.test")), RData::A(GOOD)];
    assert_eq!(
        data_of(&answer_from(&service, &alias_query(RecordType::A)).await),
        want
    );
    public.put(example.sign(vec![record("t.example", RData::A(BAD))]));
    let t = query_with_dnssec_ok(b"\x01t\x07example\x00", RecordType::A);
    assert_eq!(data_of(&answer_from(&service, &t).await), [RData::A(BAD)]);
    assert_eq!(
        data_of(&answer_from(&service, &alias_query(RecordType::A)).await),
        want
    );
    assert_eq!(
        public.heard("alias.example", RecordType::A),
        2,
        "not cached"
    );
    let at =
        tadoru_core::CacheKey::new(name("www.corp.test"), Class::IN, service.cache_generation());
    assert!(
        service
            .cache()
            .get(&at, RecordType::CNAME, std::time::Instant::now())
            .is_none(),
        "a link of the loop at the forward's name is in the shared part"
    );
}

/// A question for every type, over TCP, where the scrub keeps every record of the names that
/// the chain reads: the answer is the alias alone, and the forward is not asked, for an answer of
/// ANY at an alias is the alias. The same for an RRSIG question, and for a question for the
/// alias itself, which reads no target. A signed DNAME into the forward's suffix answers ANY with
/// the DNAME alone, judged as the aliases of a chase. Breaks: no cut for ANY and RRSIG, and the
/// client gets the address of `public` over TCP. Judge the cut ANY as an answer to its own
/// question, and the DNAME alone does not pass as an answer of ANY at the name asked, so the
/// client gets SERVFAIL.
#[tokio::test]
async fn a_question_of_any_or_rrsig_keeps_the_alias_alone() {
    let (root, public, dc, corp, example) = zones();
    public.put(alias_with(
        &example,
        corp.sign(vec![record("www.corp.test", RData::A(BAD))]),
    ));
    let service = forward_over(&root, &public, &dc).await;
    for qtype in [RecordType::ANY, RecordType::RRSIG, RecordType::CNAME] {
        let answer = over_tcp(&service, &alias_query(qtype)).await;
        assert_eq!(answer.rcode(), Rcode::NOERROR, "{qtype}: {answer:?}");
        assert_eq!(
            data_of(&answer),
            [RData::Cname(name("www.corp.test"))],
            "{qtype}"
        );
        assert!(
            answer
                .answers
                .iter()
                .all(|record| record.name == name("alias.example")),
            "{qtype}: {:?}",
            answer.answers
        );
    }
    let mut renamed = example.sign(vec![record("d.example", RData::Dname(name("corp.test")))]);
    renamed.extend(corp.sign(vec![record("www.corp.test", RData::A(BAD))]));
    public
        .table
        .lock()
        .unwrap()
        .insert((name("www.d.example"), RecordType::ANY), renamed);
    let answer = over_tcp(
        &service,
        &query_with_dnssec_ok(b"\x03www\x01d\x07example\x00", RecordType::ANY),
    )
    .await;
    assert_eq!(answer.rcode(), Rcode::NOERROR, "the DNAME: {answer:?}");
    assert_eq!(
        data_of(&answer),
        [RData::Dname(name("corp.test"))],
        "the DNAME"
    );
    // The answer of the alias question is judged whole, as before, and the validator reads the
    // keys of `corp.test` from the forward for the volunteered set. No question of the name
    // reaches the forward.
    let asked: usize = [
        RecordType::A,
        RecordType::ANY,
        RecordType::RRSIG,
        RecordType::CNAME,
    ]
    .into_iter()
    .map(|qtype| dc.heard("www.corp.test", qtype))
    .sum();
    assert_eq!(asked, 0, "the forward was asked");
}

/// A DNAME of `public` that leads into the name of a forward and still rewrites that name:
/// `a.example DNAME example`, asked for `www.a.a.example`, steps to `www.a.example`, which a
/// forward owns, and the same DNAME rewrites that name again to `www.example`. A cut there would
/// keep a DNAME that says where the forward's name leads, beside the forward's own answer for it.
/// So the answer fails closed with SERVFAIL, and the forward is not asked. A second question gets
/// the same SERVFAIL. Break: drop the test of
/// `AliasExit::rewritten_in` in `Forwarder::judge`, and the forward is asked and its address goes
/// out behind the DNAME.
#[tokio::test]
async fn a_dname_that_still_rewrites_the_name_of_a_forward_fails_closed() {
    let root = Signed::around_now(".");
    let (public, dc) = (Served::at(60), Served::at(61));
    let example = delegated(&root, &public, "example", &[&public]);
    dc.put(example.key_set());
    dc.put(example.sign(vec![record("www.a.example", RData::A(GOOD))]));
    let mut said = example.sign(vec![record("a.example", RData::Dname(name("example")))]);
    said.extend(example.sign(vec![record("www.example", RData::A(BAD))]));
    public
        .table
        .lock()
        .unwrap()
        .insert((name("www.a.a.example"), RecordType::A), said);
    let settings = signed_settings(&root, &public, &[], Vec::new(), Arc::default()).await;
    let forward = tadoru_core::Forward::new(
        name("www.a.example"),
        tadoru_core::Forwarder::Plain(dc.serve().await),
        Vec::new(),
        tadoru_core::Dnssec::Validate,
        true,
    );
    let service = DnsService::new().built_with(Settings {
        forwards: tadoru_core::Forwards::of(vec![forward]),
        ..settings
    });
    let question = query_with_dnssec_ok(b"\x03www\x01a\x01a\x07example\x00", RecordType::A);
    for _ in 0..2 {
        let answer = answer_from(&service, &question).await;
        assert_eq!(answer.rcode(), Rcode::SERVFAIL, "{answer:?}");
        assert!(data_of(&answer).is_empty(), "{answer:?}");
    }
    assert_eq!(
        public.heard("www.a.a.example", RecordType::A),
        1,
        "the second question gets the failure the first one left"
    );
    assert_eq!(
        dc.heard("www.a.example", RecordType::A),
        0,
        "the forward was asked"
    );
}

/// The same at a later crossing. `public` answers `q.a.example` with a signed
/// `a.example DNAME lab` and its CNAME to `q.lab`, with nothing at `q.lab`, so the chase asks the
/// stub `lab`, and its half keeps the DNAME. The stub answers `q.lab CNAME www.a.example`, a name of
/// a forward that the DNAME of the first half also rewrites. The chain fails closed with SERVFAIL
/// at that crossing, and the forward is not asked. Break: drop the test of `rewrites_name` in
/// `DnsService::continue_chain`, and the forward's address goes out behind the DNAME.
#[tokio::test]
async fn a_dname_of_an_earlier_half_that_rewrites_a_later_crossing_fails_closed() {
    let root = Signed::around_now(".");
    let (public, dc, lab) = (Served::at(60), Served::at(61), Served::at(62));
    let example = delegated(&root, &public, "example", &[&public]);
    let stub = delegated(&root, &public, "lab", &[&lab]);
    dc.put(example.key_set());
    dc.put(example.sign(vec![record("www.a.example", RData::A(GOOD))]));
    lab.put(stub.sign(vec![record("q.lab", RData::Cname(name("www.a.example")))]));
    let mut said = example.sign(vec![record("a.example", RData::Dname(name("lab")))]);
    said.push(record("q.a.example", RData::Cname(name("q.lab"))));
    public
        .table
        .lock()
        .unwrap()
        .insert((name("q.a.example"), RecordType::A), said);
    let settings = signed_settings(
        &root,
        &public,
        &[("lab", &[&lab])],
        Vec::new(),
        Arc::default(),
    )
    .await;
    let forward = tadoru_core::Forward::new(
        name("www.a.example"),
        tadoru_core::Forwarder::Plain(dc.serve().await),
        Vec::new(),
        tadoru_core::Dnssec::Validate,
        true,
    );
    let service = DnsService::new().built_with(Settings {
        forwards: tadoru_core::Forwards::of(vec![forward]),
        ..settings
    });
    let answer = answer_from(
        &service,
        &query_with_dnssec_ok(b"\x01q\x01a\x07example\x00", RecordType::A),
    )
    .await;
    assert_eq!(answer.rcode(), Rcode::SERVFAIL, "{answer:?}");
    assert!(data_of(&answer).is_empty(), "{answer:?}");
    assert_eq!(
        lab.heard("q.lab", RecordType::A),
        1,
        "the stub was not asked"
    );
    assert_eq!(
        dc.heard("www.a.example", RecordType::A),
        0,
        "the forward was asked"
    );
}

/// The rows of `AliasExit::rewritten_in`: a DNAME that the exit keeps rewrites its target where
/// the target is strictly below its owner, in any case of letters, and wherever the DNAME stands
/// among the kept aliases. A DNAME that the exit does not keep, its own owner, and a name beside
/// the owner do not count. Break: drop the test that the target is not the owner, and the row of
/// the owner fires.
#[test]
fn the_rows_of_a_dname_that_rewrites_the_exit() {
    let cname = |owner: &str, target: &str| record(owner, RData::Cname(name(target)));
    let dname = |owner: &str, target: &str| record(owner, RData::Dname(name(target)));
    // What a row is, its records, the places that the exit keeps, its target, and whether a
    // DNAME rewrites the target.
    type Row<'a> = (&'a str, Vec<Record<'static>>, Vec<usize>, &'a str, bool);
    let rows: Vec<Row<'_>> = vec![
        (
            "the owner itself",
            vec![dname("a.example", "example")],
            vec![0],
            "a.example",
            false,
        ),
        (
            "below the owner",
            vec![dname("a.example", "example")],
            vec![0],
            "www.a.example",
            true,
        ),
        (
            "beside the owner",
            vec![dname("a.example", "example")],
            vec![0],
            "www.b.example",
            false,
        ),
        (
            "not kept",
            vec![dname("a.example", "example")],
            Vec::new(),
            "www.a.example",
            false,
        ),
        (
            "behind a CNAME",
            vec![
                cname("q.example", "x.b.example"),
                dname("b.example", "corp.test"),
            ],
            vec![0, 1],
            "www.b.example",
            true,
        ),
        (
            "the second of several",
            vec![
                dname("a.example", "b.example"),
                dname("b.example", "c.example"),
            ],
            vec![0, 1],
            "www.b.example",
            true,
        ),
        (
            "the target of several",
            vec![
                dname("a.example", "b.example"),
                dname("b.example", "c.example"),
            ],
            vec![0, 1],
            "www.c.example",
            false,
        ),
        (
            "a mixed-case owner",
            vec![dname("A.Example", "example")],
            vec![0],
            "www.a.example",
            true,
        ),
        (
            "at an earlier step than the last",
            vec![
                dname("a.example", "example"),
                cname("www.example", "www.a.example"),
            ],
            vec![0, 1],
            "www.a.example",
            true,
        ),
    ];
    for (what, records, used, target, want) in rows {
        let exit = crate::chase::AliasExit {
            target: name(target),
            used,
            chased: true,
        };
        assert_eq!(exit.rewritten_in(&records), want, "{what}");
    }
}

/// The rows of `Policy::exit_of` beside the matrix of short chains, on a policy of the ordinary
/// route, a stub `lab`, the forward `corp.test` and a forward `in.corp.test` inside it. Breaks:
/// the rule of today alone (the answered rows give no exit), the scan stopped at the first
/// crossing (the stub row gives no exit), a bound of the scan by the records (the row of one
/// DNAME of several steps gives no exit), a bound one step short of the client's (the row of 16
/// steps gives no exit), and only the ordinary route read as the first route of the rule (the
/// parent's denial gives no exit).
#[tokio::test]
async fn the_rows_of_an_exit_into_a_forward() {
    let root = Signed::around_now(".");
    let (public, dc, lab) = (Served::at(60), Served::at(61), Served::at(62));
    delegated(&root, &public, "corp.test", &[&dc]);
    let settings = signed_settings(&root, &public, &[("lab", &[&lab])], Vec::new(), zoned()).await;
    let at = dc.serve().await;
    let forward = |suffix: &str| {
        tadoru_core::Forward::new(
            name(suffix),
            tadoru_core::Forwarder::Plain(at),
            Vec::new(),
            tadoru_core::Dnssec::Validate,
            true,
        )
    };
    let service = DnsService::new().built_with(Settings {
        forwards: tadoru_core::Forwards::of(vec![forward("corp.test"), forward("in.corp.test")]),
        ..settings
    });
    let policy = service.inner.policy.load_full();
    let cname = |owner: &str, target: &str| record(owner, RData::Cname(name(target)));
    let dname = |owner: &str, target: &str| record(owner, RData::Dname(name(target)));
    let address = |owner: &str| record(owner, RData::A(BAD));
    let ordinary = RouteKind::Ordinary;
    let parent = RouteKind::Forward(name("corp.test"));
    // The alias steps of one reply that the client of the resolver takes, as many links.
    let mut long: Vec<Record<'static>> = (1..16)
        .map(|at| {
            let from = match at {
                1 => "q.example".to_owned(),
                _ => format!("a{}.example", at - 1),
            };
            cname(&from, &format!("a{at}.example"))
        })
        .collect();
    long.push(cname("a15.example", "www.corp.test"));
    long.push(address("www.corp.test"));
    // The exit that a row wants: its target, the places of the aliases before it, and the chase.
    type Want = Option<(&'static str, Vec<usize>, bool)>;
    // What a row is, its question and type, the code, the records, and the route that answers.
    type Row<'a> = (
        &'a str,
        &'a str,
        RecordType,
        Rcode,
        Vec<Record<'static>>,
        &'a RouteKind,
        Want,
    );
    let rows: Vec<Row<'_>> = vec![
        (
            "an answered chain into the forward",
            "q.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![
                cname("q.example", "www.corp.test"),
                address("www.corp.test"),
            ],
            &ordinary,
            Some(("www.corp.test", vec![0], true)),
        ),
        (
            "one DNAME of four steps",
            "www.a.a.a.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![
                dname("a.example", "example"),
                cname("www.example", "www.corp.test"),
                address("www.corp.test"),
            ],
            &ordinary,
            Some(("www.corp.test", vec![0, 0, 0, 1], true)),
        ),
        (
            "sixteen steps",
            "q.example",
            RecordType::A,
            Rcode::NOERROR,
            long.clone(),
            &ordinary,
            Some(("www.corp.test", (0..16).collect(), true)),
        ),
        (
            "a stub before the forward",
            "q.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![
                cname("q.example", "x.lab"),
                cname("x.lab", "www.corp.test"),
                address("www.corp.test"),
            ],
            &ordinary,
            Some(("x.lab", vec![0], true)),
        ),
        (
            "an answered chain into the stub",
            "q.example",
            RecordType::A,
            Rcode::NOERROR,
            vec![cname("q.example", "x.lab"), address("x.lab")],
            &ordinary,
            None,
        ),
        (
            "the forward's own alias",
            "a.corp.test",
            RecordType::A,
            Rcode::NOERROR,
            vec![cname("a.corp.test", "b.corp.test"), address("b.corp.test")],
            &parent,
            None,
        ),
        (
            "the parent's denial at the name of the forward inside it",
            "x.corp.test",
            RecordType::A,
            Rcode::NXDOMAIN,
            vec![cname("x.corp.test", "box.in.corp.test")],
            &parent,
            Some(("box.in.corp.test", vec![0], true)),
        ),
        (
            "a question for the alias itself",
            "q.example",
            RecordType::CNAME,
            Rcode::NOERROR,
            vec![
                cname("q.example", "www.corp.test"),
                address("www.corp.test"),
            ],
            &ordinary,
            None,
        ),
        (
            "YXDOMAIN, whose records are no answer to cut",
            "q.example",
            RecordType::A,
            Rcode::YXDOMAIN,
            vec![
                cname("q.example", "www.corp.test"),
                address("www.corp.test"),
            ],
            &ordinary,
            None,
        ),
        (
            "ANY into the forward",
            "q.example",
            RecordType::ANY,
            Rcode::NOERROR,
            vec![
                cname("q.example", "www.corp.test"),
                address("www.corp.test"),
            ],
            &ordinary,
            Some(("www.corp.test", vec![0], false)),
        ),
        (
            "RRSIG into the forward",
            "q.example",
            RecordType::RRSIG,
            Rcode::NOERROR,
            vec![
                cname("q.example", "www.corp.test"),
                address("www.corp.test"),
            ],
            &ordinary,
            Some(("www.corp.test", vec![0], false)),
        ),
    ];
    for (what, asked, qtype, rcode, records, answering, want) in rows {
        let authorities = match rcode {
            Rcode::NXDOMAIN => vec![soa_at(&name("corp.test"))],
            _ => Vec::new(),
        };
        let question = Question {
            name: name(asked),
            qtype,
            qclass: Class::IN,
        };
        for validates in [true, false] {
            let found = policy
                .exit_of(
                    &records,
                    &authorities,
                    rcode,
                    &question,
                    (true, validates),
                    (answering, &crate::stop::Clock::new()),
                )
                .map(|exit| (exit.target.to_string(), exit.used, exit.chased));
            let want = want
                .clone()
                .map(|(target, used, chased)| (format!("{target}."), used, chased));
            assert_eq!(found, want, "{what}, validates {validates}");
        }
    }
}
