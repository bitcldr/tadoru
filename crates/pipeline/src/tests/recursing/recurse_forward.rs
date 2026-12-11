//! The walk from the root and the names of a `[[forward]]`: an alias of the public tree into such
//! a name ends the walk, and the forward answers for the target. No public server hears the name.
//!
//! The public tree is one root on loopback, authoritative for every name, so every target is
//! inside the zone asked and its data comes in the same reply. The forward `corp.example` goes to a
//! router on loopback that answers `host.corp.example` and `x.corp.example`.

use std::sync::Mutex;

use super::*;

/// The questions that a fake server heard, in order, as lower-case names with the final dot.
type Heard = Arc<Mutex<Vec<(String, RecordType)>>>;

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
}

fn cname(owner: &str, target: &str) -> Record<'static> {
    record(owner, RData::Cname(name(target)))
}

fn dname(owner: &str, target: &str) -> Record<'static> {
    record(owner, RData::Dname(name(target)))
}

fn a(owner: &str, address: [u8; 4]) -> Record<'static> {
    record(owner, RData::A(std::net::Ipv4Addr::from(address)))
}

/// The data of the public tree at the names of the forward, which no client may get.
const PUBLIC: [u8; 4] = [6, 6, 6, 6];

/// What the root answers for `qname`, with AA set: an alias into the forward with the public data
/// at its target, an alias into it alone, the alias of a DNAME, or an address. A name with nothing of its own is a NODATA,
/// so a shortened query goes on.
fn public_answer(qname: &Name<'_>) -> Vec<Record<'static>> {
    let text = qname.to_string().to_lowercase();
    let text = text.trim_end_matches('.');
    let under = |suffix: &str| qname.is_subdomain_of(&name(suffix)) && text != suffix;
    match text {
        "www.example.com" | "ds.example.com" => {
            let target = match text {
                "www.example.com" => "host.corp.example",
                _ => "corp.example",
            };
            vec![cname(text, target), a(target, PUBLIC)]
        }
        "lab.example.com" => vec![
            cname(text, "x.lab.corp.example"),
            a("x.lab.corp.example", PUBLIC),
        ],
        "plain.example.com" => vec![a(text, [203, 0, 113, 7])],
        "far.example.com" => vec![cname(text, "host.corp.example")],
        _ if under("dn.example.com") => {
            let rewritten = text.replace("dn.example.com", "corp.dn.example.com");
            vec![
                dname("dn.example.com", "corp.dn.example.com"),
                cname(text, &rewritten),
            ]
        }
        _ if under("old.example.com") => {
            let rewritten = text.replace("old.example.com", "new.example.com");
            vec![
                dname("old.example.com", "new.example.com"),
                cname(text, &rewritten),
                cname(&rewritten, "host.p.old.example.com"),
            ]
        }
        _ if under("any.example.com") => {
            let rewritten = text.replace("any.example.com", "corp.example");
            vec![
                dname("any.example.com", "corp.example"),
                cname(text, &rewritten),
            ]
        }
        _ if qname.is_subdomain_of(&name("corp.example")) => vec![a(text, PUBLIC)],
        _ => Vec::new(),
    }
}

/// The public root at [`ROOT`]: it primes with itself, and answers each name as
/// [`public_answer`] says. It notes every question but the priming one.
async fn public_root() -> (SocketAddr, Heard) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let heard: Heard = Arc::default();
    let noted = Arc::clone(&heard);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            if question.name.is_root() && question.qtype == RecordType::NS {
                reply
                    .answers
                    .push(record(".", RData::Ns(name("a.root-servers.net"))));
                reply
                    .additionals
                    .push(a("a.root-servers.net", ROOT.octets()));
            } else {
                let text = question.name.to_string().to_lowercase();
                noted.lock().unwrap().push((text, question.qtype));
                reply.answers = public_answer(&question.name);
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, heard)
}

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

/// How many questions of `heard` are for `qname` exactly.
fn heard_of(heard: &Heard, qname: &str) -> usize {
    let qname = name(qname);
    heard
        .lock()
        .unwrap()
        .iter()
        .filter(|(text, _)| Name::from_text(text).is_some_and(|at| at == qname))
        .count()
}

/// The router of the forward `corp.example`: an address for `host.corp.example` and `x.corp.example`, and
/// NXDOMAIN for anything else.
async fn router() -> (SocketAddr, Heard) {
    let table = std::collections::HashMap::from([
        (
            ("host.corp.example.".to_owned(), RecordType::A),
            vec![a("host.corp.example", [198, 51, 100, 7])],
        ),
        (
            ("x.corp.example.".to_owned(), RecordType::A),
            vec![a("x.corp.example", [198, 51, 100, 8])],
        ),
    ]);
    scripted_denying(table, Vec::new()).await
}

/// A service in the recursive mode over the public root, with the forward `corp.example` to the
/// router, and with `zones` as its own zones.
async fn service_with(zones: Arc<zone::Zones>) -> (DnsService, Heard, Heard) {
    let (root, public) = public_root().await;
    let (router, routed) = router().await;
    let service = recursing(root);
    let running = settings_of(&service);
    service.reload(
        Revision::new(2),
        Settings {
            forwards: tadoru_core::Forwards::of(vec![forward_to("corp.example", router)]),
            zones,
            ..running
        },
    );
    (service, public, routed)
}

async fn service() -> (DnsService, Heard, Heard) {
    service_with(zones_from(&[])).await
}

fn typed(text: &str, qtype: RecordType) -> Vec<u8> {
    let mut wire = Vec::new();
    name(text).write(&mut wire);
    query_for(&wire, qtype)
}

async fn ask(service: &DnsService, text: &str, qtype: RecordType) -> Message<'static> {
    answer_as(service, &typed(text, qtype), "192.0.2.10").await
}

/// A public alias into the name of a forward takes the target from the forward. The public data
/// at that name, which came in the same reply, is not served, and no public server hears the name.
/// A name that no forward owns walks as before, and the router hears nothing of it. Breaks: build
/// the walk with no suffixes in `build_ordinary` (the client gets the public data). Leave the exit
/// out of the answer in `recurse` (the client gets SERVFAIL).
#[tokio::test]
async fn a_walk_into_a_forward_asks_no_public_server_past_it() {
    let (service, public, routed) = service().await;

    let reply = ask(&service, "www.example.com", RecordType::A).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR, "{reply:?}");
    assert_eq!(
        reply.answers,
        vec![
            cname("www.example.com", "host.corp.example"),
            a("host.corp.example", [198, 51, 100, 7]),
        ]
    );
    assert_eq!(below(&public, "corp.example"), 0);
    assert_eq!(heard_of(&routed, "host.corp.example"), 1);

    let plain = ask(&service, "plain.example.com", RecordType::A).await;
    assert_eq!(
        plain.answers,
        vec![a("plain.example.com", [203, 0, 113, 7])]
    );
    assert_eq!(
        routed.lock().unwrap().len(),
        1,
        "the router heard the target alone"
    );
}

/// The alias of a walk that stopped at the name of a forward is not cached, so a second question
/// walks the alias again, and the ordinary part of the cache holds no set of it. The answer of the
/// forward is the forward's to keep. Break: keep what the walk lets the cache keep for a hand-off
/// in `recurse`, and the cache holds the alias.
#[tokio::test]
async fn the_alias_question_is_not_cached() {
    let (service, public, routed) = service().await;
    for _ in 0..2 {
        let reply = ask(&service, "www.example.com", RecordType::A).await;
        assert_eq!(reply.answers.len(), 2, "{reply:?}");
    }
    assert_eq!(heard_of(&public, "www.example.com"), 2);
    assert_eq!(heard_of(&routed, "host.corp.example"), 1);
    let key = tadoru_core::CacheKey::new(
        name("www.example.com"),
        Class::IN,
        service.cache_generation(),
    );
    for rtype in [RecordType::CNAME, RecordType::A] {
        let hit = service.inner.cache.get(&key, rtype, Instant::now());
        assert!(hit.is_none(), "{rtype}: {hit:?}");
    }
}

/// A question for every type over a DNAME into the forward, and an RRSIG question over a CNAME
/// into it, get the aliases alone, as a cut forwarded answer does: NOERROR, and the forward is not
/// asked. Break: give an ANY or RRSIG question the exit in `handed_off`, and the chase finds no
/// target to follow and answers SERVFAIL.
#[tokio::test]
async fn any_and_rrsig_get_the_aliases_alone() {
    let (service, public, routed) = service().await;
    let any = ask(&service, "y.any.example.com", RecordType::ANY).await;
    assert_eq!(any.rcode(), Rcode::NOERROR, "{any:?}");
    assert_eq!(
        any.answers,
        vec![
            dname("any.example.com", "corp.example"),
            cname("y.any.example.com", "y.corp.example"),
        ]
    );
    let rrsig = ask(&service, "www.example.com", RecordType::RRSIG).await;
    assert_eq!(rrsig.rcode(), Rcode::NOERROR, "{rrsig:?}");
    assert_eq!(
        rrsig.answers,
        vec![cname("www.example.com", "host.corp.example")]
    );
    assert!(routed.lock().unwrap().is_empty());
    assert_eq!(below(&public, "corp.example"), 0);
}

/// A DNAME before the cut that rewrites the name of the forward says what that name leads to, so
/// neither half can go: SERVFAIL for every type, ANY and RRSIG included, and the forward is not
/// asked. Break: drop the check of the DNAME in `handed_off`, and ANY and RRSIG get the aliases.
#[tokio::test]
async fn a_dname_onto_the_forward_fails_closed() {
    let (root, public) = public_root().await;
    let (router, routed) = router().await;
    let service = recursing(root);
    let running = settings_of(&service);
    service.reload(
        Revision::new(2),
        Settings {
            forwards: tadoru_core::Forwards::of(vec![forward_to("corp.dn.example.com", router)]),
            ..running
        },
    );
    for qtype in [RecordType::ANY, RecordType::RRSIG, RecordType::A] {
        let reply = ask(&service, "x.dn.example.com", qtype).await;
        assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{qtype}: {reply:?}");
    }
    assert!(routed.lock().unwrap().is_empty());
    assert_eq!(below(&public, "corp.dn.example.com"), 0);
}

/// A DNAME, and then a plain alias of the rewritten name into the name of a forward that the DNAME
/// rewrites. An ANY question stops at that alias as a hand-off, as every other type does, so the
/// DNAME before it fails the answer closed: SERVFAIL for ANY and for A, and the forward is not
/// asked. Break: stop an ANY question at every plain alias in the reader, and ANY gets NOERROR
/// with the aliases.
#[tokio::test]
async fn an_any_alias_after_a_dname_onto_the_forward_fails_closed() {
    let (root, public) = public_root().await;
    let (router, routed) = router().await;
    let service = recursing(root);
    let running = settings_of(&service);
    service.reload(
        Revision::new(2),
        Settings {
            forwards: tadoru_core::Forwards::of(vec![forward_to("p.old.example.com", router)]),
            ..running
        },
    );
    for qtype in [RecordType::ANY, RecordType::A] {
        let reply = ask(&service, "x.old.example.com", qtype).await;
        assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{qtype}: {reply:?}");
    }
    assert!(routed.lock().unwrap().is_empty());
    assert_eq!(below(&public, "p.old.example.com"), 0);
}

/// A client with RD clear gets REFUSED with Extended DNS Error 20 for a public alias into the name
/// of a forward, after a client with RD set got its answer: nothing of the hand-off is in the
/// cache, not even the alias that a question for the CNAME would read, and this server does not
/// recurse for that client. Break: keep what the walk lets the cache keep for a hand-off in
/// `recurse`, and the client with RD clear reads the alias from the cache.
#[tokio::test]
async fn a_client_with_rd_clear_is_refused_after_a_hand_off() {
    let (service, _public, _routed) = service().await;
    let reply = ask(&service, "www.example.com", RecordType::A).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR, "{reply:?}");
    let mut wire = Vec::new();
    name("www.example.com").write(&mut wire);
    let mut quiet = query_with_edns(&wire, RecordType::CNAME, 1232);
    quiet[2] &= !0x01;
    let refused = answer_as(&service, &quiet, "192.0.2.10").await;
    assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused:?}");
    assert_eq!(crate::tests::extended_errors::codes(&refused), vec![20]);
}

/// A zone of this server inside the suffix of the forward wins over the forward, so the name where
/// the walk stopped is answered from the zone. The check of rebinding refuses a public alias into a
/// zone of this server before any chase, so it is off here. Break: leave the name of the exit out
/// of the crossings in `continue_chain`, and the chase finds no crossing and answers SERVFAIL.
#[tokio::test]
async fn a_zone_of_this_server_answers_a_handed_name() {
    let lab = "$TTL 300\n\
               @   IN SOA ns.lab.corp.example. admin.lab.corp.example. ( 1 3600 600 604800 300 )\n\
               @   IN NS  ns.lab.corp.example.\n\
               x   IN A   10.0.0.5\n";
    let (service, public, routed) =
        service_with(zones_from(&[("lab", "lab.corp.example.", lab)])).await;
    let running = settings_of(&service);
    service.reload(
        Revision::new(3),
        Settings {
            rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
            ..running
        },
    );
    let reply = ask(&service, "lab.example.com", RecordType::A).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR, "{reply:?}");
    assert_eq!(
        reply.answers,
        vec![
            cname("lab.example.com", "x.lab.corp.example"),
            a("x.lab.corp.example", [10, 0, 0, 5]),
        ]
    );
    assert_eq!(below(&public, "corp.example"), 0);
    assert!(routed.lock().unwrap().is_empty());
}

/// A forward whose client is not built sends its names to the ordinary route, which is the walk.
/// The walk refuses each of them at its entry, so the server fails closed with no public fallback:
/// an alias into the suffix, a direct question below it, a direct DS question at it, and an alias
/// into it for a DS question each get SERVFAIL, and no public server hears the suffix. Breaks: drop
/// the check at the entry of `walk` (the root hears `x.corp.example`). Give the DS exception without
/// the mark of a chain fetch (the root hears `corp.example DS`).
#[tokio::test]
async fn a_forward_with_no_client_fails_closed() {
    let (service, public, routed) = service().await;
    let running = service.inner.policy.load_full();
    service.inner.policy.store(Arc::new(Policy {
        revision: running.revision,
        settings: running.settings.clone(),
        forwarder: running.forwarder.clone(),
        by_suffix: Vec::new(),
        stubs: running.stubs.clone(),
        cache_generation: running.cache_generation,
        asking: Arc::clone(&running.asking),
        names_epoch: Arc::clone(&running.names_epoch),
    }));
    for (qname, qtype) in [
        ("www.example.com", RecordType::A),
        ("x.corp.example", RecordType::A),
        ("corp.example", RecordType::DS),
        ("ds.example.com", RecordType::DS),
    ] {
        let reply = ask(&service, qname, qtype).await;
        assert_eq!(reply.rcode(), Rcode::SERVFAIL, "{qname} {qtype}: {reply:?}");
    }
    assert_eq!(
        below(&public, "corp.example"),
        0,
        "{:?}",
        public.lock().unwrap()
    );
    assert!(routed.lock().unwrap().is_empty());
}

/// A later half takes the same path: a zone of this server, `office.lan`, holds an alias into the
/// public tree, whose alias leads into `corp.example` with nothing at its target. The walk of the
/// public half stops there, and the router of `corp.example` answers. No public server hears the
/// name. Break: build the walk with no suffixes in `build_ordinary`, and the walk asks the root
/// for `host.corp.example`.
#[tokio::test]
async fn a_later_half_into_a_forward_asks_no_public_server() {
    let office = "$TTL 300\n\
                  @   IN SOA ns.office.lan. admin.office.lan. ( 1 3600 600 604800 300 )\n\
                  @   IN NS  ns.office.lan.\n\
                  a   IN CNAME far.example.com.\n";
    let (service, public, routed) =
        service_with(zones_from(&[("office", "office.lan.", office)])).await;
    let reply = ask(&service, "a.office.lan", RecordType::A).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR, "{reply:?}");
    assert_eq!(
        reply.answers,
        vec![
            cname("a.office.lan", "far.example.com"),
            cname("far.example.com", "host.corp.example"),
            a("host.corp.example", [198, 51, 100, 7]),
        ]
    );
    assert_eq!(heard_of(&public, "far.example.com"), 1);
    assert_eq!(below(&public, "corp.example"), 0);
    assert_eq!(heard_of(&routed, "host.corp.example"), 1);
}
