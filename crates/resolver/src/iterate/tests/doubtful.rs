//! A held reply that is doubtful for the question at hand. The walk asks a server that it did not
//! ask yet first, and reads the held reply where none is left or none says anything useful.

use super::*;
use crate::chase::testing::Signed;
use dns_proto::{ClientSubnet, Edns, Nsec, TypeBitmap};
use tadoru_core::{Fault, Unsigned};

/// What a server answers to a question, or `None` for what the fixture answers.
type Script = Box<dyn Fn(&Message<'_>, &str, RecordType) -> Option<Message<'static>> + Send + Sync>;

/// One question that a server heard: the place of the server, the name, the type, and whether the
/// question had a client subnet.
type Heard = Arc<std::sync::Mutex<Vec<(&'static str, String, RecordType, bool)>>>;

const ROOTS: [&str; 2] = ["root 1", "root 2"];
const SERVERS: [&str; 2] = ["server 1", "server 2"];

/// One or two servers of a signed root, and one or two of the signed zone `apex` below it, which
/// also hold every zone below that. In each pair the first one leads.
struct Lab {
    namespace: Namespace,
    validator: Arc<Validator>,
    heard: Heard,
    _servers: Vec<FakeServer>,
}

struct Setup<'a> {
    apex: &'static str,
    zone: &'a Signed,
    root: &'a Signed,
    /// Whether a referral of the root holds the DS set.
    referred: bool,
    roots: Vec<Script>,
    servers: Vec<Script>,
    limits: Limits,
}

impl<'a> Setup<'a> {
    fn new(apex: &'static str, zone: &'a Signed, root: &'a Signed, servers: Vec<Script>) -> Self {
        Self {
            apex,
            zone,
            root,
            referred: true,
            roots: vec![Box::new(|_, _, _| None)],
            servers,
            limits: Limits::default(),
        }
    }

    async fn start(self) -> Lab {
        let validator = validator(self.root.anchor());
        self.start_with(validator).await
    }

    async fn start_with(self, validator: Arc<Validator>) -> Lab {
        let apex = self.apex;
        let heard = Heard::default();
        let (root_keys, keys) = (self.root.key_set(), self.zone.key_set());
        let ds = self.root.sign(vec![self.zone.ds()]);
        let mut servers = Vec::new();
        let mut routes = Vec::new();
        let names: Vec<String> = (1..=self.servers.len())
            .map(|at| format!("ns{at}.{apex}"))
            .collect();
        let count = self.roots.len();
        for (at, script) in self.roots.into_iter().enumerate() {
            let (noted, root_keys, ds) = (Arc::clone(&heard), root_keys.clone(), ds.clone());
            let (names, referred) = (names.clone(), self.referred);
            let server = FakeServer::serve(Box::new(move |query| {
                let (qname, qtype) = asked(query);
                note(&noted, ROOTS[at], query);
                if let Some(message) = script(query, &qname, qtype) {
                    return Some(message);
                }
                Some(match (qname.as_str(), qtype) {
                    ("", RecordType::DNSKEY) => answer(query, root_keys.clone()),
                    (name, RecordType::DS) if name == apex => answer(query, ds.clone()),
                    _ => {
                        let glue: Vec<(&str, Option<Ipv4Addr>)> = (names.iter().enumerate())
                            .map(|(at, name)| (name.as_str(), Some(ip(11 + at as u8))))
                            .collect();
                        let mut message = referral(query, apex, &glue);
                        if referred {
                            message.authorities.extend(ds.clone());
                        }
                        message
                    }
                })
            }))
            .await;
            routes.push((ip(1 + at as u8), servers.len()));
            servers.push(server);
        }
        for (at, script) in self.servers.into_iter().enumerate() {
            let (noted, keys) = (Arc::clone(&heard), keys.clone());
            let server = FakeServer::serve(Box::new(move |query| {
                let (qname, qtype) = asked(query);
                note(&noted, SERVERS[at], query);
                Some(match script(query, &qname, qtype) {
                    Some(message) => message,
                    None if (qname.as_str(), qtype) == (apex, RecordType::DNSKEY) => {
                        answer(query, keys.clone())
                    }
                    None => nxdomain(query, apex),
                })
            }))
            .await;
            routes.push((ip(11 + at as u8), servers.len()));
            servers.push(server);
        }
        let routed: Vec<(Ipv4Addr, &FakeServer)> = (routes.iter())
            .map(|(address, at)| (*address, &servers[*at]))
            .collect();
        let mut namespace = Namespace::new(&routed, self.limits);
        // A hedge asks the second server too where the first one is slow, so it is off.
        namespace.iteration =
            (namespace.iteration.with_hedge(false)).with_validator(Arc::clone(&validator));
        let now = std::time::Instant::now();
        if count == 2 {
            namespace.iteration.delegations = Arc::new(Delegations::default());
            let until = now + Duration::from_secs(3600);
            let names = ["a.root-servers.net", "b.root-servers.net"];
            let set = |records| RecordSet::new(records).unwrap();
            let root = Delegation::new(
                Name::root(),
                Known::new(
                    set(names.iter().map(|name| ns(".", name)).collect()),
                    until,
                    Source::Answer,
                ),
                (names.iter().enumerate())
                    .map(|(at, name)| {
                        let address = set(vec![a(name, ip(1 + at as u8))]);
                        Known::new(address, until, Source::Additional)
                    })
                    .collect(),
            )
            .unwrap();
            let delegations = &namespace.iteration.delegations;
            assert!(delegations.insert(root, &Name::root(), now));
        }
        // The second one of each pair has a latency, so the first one, with none, leads.
        for second in [ip(2), ip(12)] {
            let health = &namespace.iteration.health;
            health.record(IpAddr::V4(second), Duration::from_millis(250), now);
        }
        Lab {
            namespace,
            validator,
            heard,
            _servers: servers,
        }
    }
}

fn note(heard: &Heard, place: &'static str, query: &Message<'_>) {
    let (qname, qtype) = asked(query);
    let subnet = option_of(query).is_some();
    heard.lock().unwrap().push((place, qname, qtype, subnet));
}

fn option_of(query: &Message<'_>) -> Option<ClientSubnet> {
    query.edns.as_ref()?.client_subnet()?.ok()
}

/// The option that a client with a subnet sends.
fn client() -> ClientSubnet {
    ClientSubnet::new("93.184.216.34".parse().unwrap(), 24)
}

/// `message`, with the option of `query` and this SCOPE where the query had one.
fn scoped(query: &Message<'_>, mut message: Message<'static>, scope: u8) -> Message<'static> {
    message.edns = option_of(query)
        .map(|option| Edns::new(1232).with_client_subnet(Some(&option.with_scope(scope))));
    message
}

impl Lab {
    async fn ask(
        &self,
        qname: &str,
        qtype: RecordType,
        checking_disabled: bool,
        client_subnet: Option<ClientSubnet>,
    ) -> Result<Walked, IterationError> {
        let request = Request {
            dnssec_ok: true,
            checking_disabled,
            client_subnet,
            ..Request::new(question(qname, qtype))
        };
        self.namespace
            .iteration
            .resolve(&request, Instant::now() + Duration::from_secs(3))
            .await
    }

    /// How often each of the two servers of `places` heard a question.
    fn times(&self, places: [&str; 2], qname: &str, qtype: RecordType) -> [usize; 2] {
        let heard = self.heard.lock().unwrap();
        places.map(|place| {
            (heard.iter())
                .filter(|(at, name, rtype, _)| *at == place && name == qname && *rtype == qtype)
                .count()
        })
    }
}

fn question(qname: &str, qtype: RecordType) -> Question<'static> {
    Question {
        name: name(qname),
        qtype,
        qclass: Class::IN,
    }
}

fn state(walked: &Walked) -> Validation {
    walked.verdict.as_ref().expect("a verdict").validation
}

/// A reply with no answer, and `authorities`.
fn nodata(query: &Message<'_>, authorities: Vec<Record<'static>>) -> Message<'static> {
    let mut message = reply(query, true);
    message.authorities = authorities;
    message
}

fn unsigned(records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    records
        .into_iter()
        .filter(|record| record.record_type() != RecordType::RRSIG)
        .collect()
}

/// The records with which `zone`, at `apex`, proves that `child` below it is a cut with no DS set.
fn no_ds(zone: &Signed, apex: &str, child: &str, seconds: u32) -> Vec<Record<'static>> {
    let nsec = Nsec {
        next_domain_name: name(&format!("zz.{apex}")),
        type_bit_maps: TypeBitmap::from_types(&[
            RecordType::NS,
            RecordType::RRSIG,
            RecordType::NSEC,
        ]),
    };
    let mut records = vec![
        soa(apex),
        Record::new(name(child), Class::IN, ttl(300), RData::Nsec(nsec)),
    ];
    for record in &mut records {
        record.ttl = ttl(seconds);
    }
    records
        .into_iter()
        .flat_map(|record| zone.sign(vec![record]))
        .collect()
}

/// A server that does not name the unsigned zone in its SOA reply does not decide the second reply,
/// which came from a server that does. The chase of the second reply asks that server. The first
/// server sends no SOA record, or the one of the zone above. Break: read a held reply from before
/// the second one as any other. The reply with no record is doubtful for its TTL too.
#[tokio::test]
async fn the_chase_of_a_second_reply_asks_a_server_not_asked_yet() {
    let (root, example) = (Signed::around_now("."), Signed::around_now("example"));
    for first in [vec![], vec![soa("example")]] {
        for checking_disabled in [false, true] {
            let servers = [first.clone(), vec![soa("child.example")]].map(|named| -> Script {
                let proof = no_ds(&example, "example", "child.example", 300);
                Box::new(move |query, qname, qtype| {
                    Some(match (qname, qtype) {
                        ("child.example", RecordType::DS) => nodata(query, proof.clone()),
                        ("www.child.example", RecordType::A) => {
                            answer(query, vec![a("www.child.example", ip(99))])
                        }
                        ("www.child.example", RecordType::SOA) => nodata(query, named.clone()),
                        _ => return None,
                    })
                })
            });
            let lab = Setup::new("example", &example, &root, servers.into())
                .start()
                .await;
            let walked = lab
                .ask("www.child.example", RecordType::A, checking_disabled, None)
                .await
                .expect("an answer");
            let proved = Validation::Insecure(Unsigned::Proved);
            assert_eq!(state(&walked), proved, "{first:?}");
            for qtype in [RecordType::A, RecordType::SOA] {
                assert_eq!(lab.times(SERVERS, "www.child.example", qtype), [1, 1]);
            }
        }
    }
}

/// A DS set with no signature, from the first of two root servers, does not decide the second reply
/// either: its chase asks the other root server. The key set of the first child server has no
/// signature, or is good. Break: as above.
#[tokio::test]
async fn the_chase_of_a_second_key_set_asks_the_other_parent_server() {
    let (root, example) = (Signed::around_now("."), Signed::around_now("example"));
    for bare_keys in [true, false] {
        for checking_disabled in [false, true] {
            let first_keys = match bare_keys {
                true => unsigned(example.key_set()),
                false => example.key_set(),
            };
            let ds = example.ds();
            let mut setup = Setup::new(
                "example",
                &example,
                &root,
                vec![
                    Box::new(move |query, qname, qtype| {
                        ((qname, qtype) == ("example", RecordType::DNSKEY))
                            .then(|| answer(query, first_keys.clone()))
                    }),
                    Box::new(|_, _, _| None),
                ],
            );
            setup.referred = false;
            setup.roots = vec![
                Box::new(move |query, qname, qtype| {
                    ((qname, qtype) == ("example", RecordType::DS))
                        .then(|| answer(query, vec![ds.clone()]))
                }),
                Box::new(|_, _, _| None),
            ];
            let lab = setup.start().await;
            let walked = lab
                .ask("example", RecordType::DNSKEY, checking_disabled, None)
                .await
                .expect("an answer");
            assert_eq!(state(&walked), Validation::Secure, "bare {bare_keys}");
            assert_eq!(lab.times(ROOTS, "example", RecordType::DS), [1, 1]);
            assert_eq!(lab.times(SERVERS, "example", RecordType::DNSKEY), [1, 1]);
        }
    }
}

/// Outside the chase of a second reply, the Bogus link in the chain store decides a later chase that
/// needs a refused DS set. Here another key signed the set of the first root server. So the target
/// of the alias is Bogus too, and the other root server hears nothing. Break: store no Bogus link.
#[tokio::test]
async fn a_refused_ds_set_decides_a_later_chase_by_its_link() {
    let (root, example) = (Signed::around_now("."), Signed::around_now("example"));
    let forged = Signed::around_now(".").sign(vec![example.ds()]);
    let alias = example.sign(vec![cname("a.example", "b.example")]);
    let target = example.sign(vec![a("b.example", ip(99))]);
    let mut setup = Setup::new(
        "example",
        &example,
        &root,
        vec![Box::new(move |query, qname, _| {
            Some(match qname {
                "a.example" => answer(query, alias.clone()),
                "b.example" => answer(query, target.clone()),
                _ => return None,
            })
        })],
    );
    setup.referred = false;
    setup.roots = vec![
        Box::new(move |query, qname, qtype| {
            ((qname, qtype) == ("example", RecordType::DS)).then(|| answer(query, forged.clone()))
        }),
        Box::new(|_, _, _| None),
    ];
    let lab = setup.start().await;
    let walked = lab
        .ask("a.example", RecordType::A, true, None)
        .await
        .expect("an answer");
    let sets = &walked.verdict.as_ref().expect("a verdict").sets;
    assert_eq!(sets.len(), 2);
    let bogus = |judged: &crate::chase::Judged| matches!(judged.validation, Validation::Bogus(_));
    assert!(sets.iter().all(bogus), "{:?}", lab.heard.lock().unwrap());
    assert_eq!(lab.times(ROOTS, "example", RecordType::DS), [1, 0]);
    let now = std::time::Instant::now();
    let link = lab.validator.chain.get(&name("example"), now);
    let link = link.expect("a link");
    assert!(matches!(link.link(), crate::chain::Link::Bogus(_)));
}

/// What ends the use of the first proof between the two chases of one walk.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Nothing,
    Ttl,
    /// The Original TTL that the signatures of the proof have, in seconds. The records say 300.
    Original(u32),
    Flush,
}

/// An alias in the unsigned `child.example` leads to a name in it, and each has a chase of its own.
/// The first one reads the proof of the first server that the child has no DS set. The second server
/// has a DS set for it, and a child with no keys. The proof ends between the two chases, or it does
/// not.
async fn proof_that_ends(end: End, servers: usize) -> Lab {
    let (root, example) = (Signed::around_now("."), Signed::around_now("example"));
    let validator = validator(root.anchor());
    let seconds = match end {
        End::Ttl => 0,
        End::Original(seconds) => seconds,
        End::Nothing | End::Flush => 300,
    };
    let mut proof = no_ds(&example, "example", "child.example", seconds);
    if end != End::Ttl {
        proof.iter_mut().for_each(|record| record.ttl = ttl(300));
    }
    let ds = example.sign(vec![Signed::around_now("child.example").ds()]);
    let scripts = (0..servers)
        .map(|at| -> Script {
            let (proof, ds, chain) = (proof.clone(), ds.clone(), Arc::clone(&validator.chain));
            Box::new(move |query, qname, qtype| {
                Some(match (qname, qtype) {
                    ("child.example", RecordType::DS) if at == 0 => nodata(query, proof.clone()),
                    ("child.example", RecordType::DS) => answer(query, ds.clone()),
                    (_, RecordType::SOA) => nodata(query, vec![soa("child.example")]),
                    ("a.child.example", RecordType::A) => {
                        answer(query, vec![cname("a.child.example", "b.child.example")])
                    }
                    ("b.child.example", RecordType::A) => {
                        if end == End::Flush {
                            chain.flush(&tadoru_core::cached::Flush::All);
                        }
                        answer(query, vec![a("b.child.example", ip(99))])
                    }
                    ("child.example", RecordType::DNSKEY) => {
                        nodata(query, vec![soa("child.example")])
                    }
                    _ => return None,
                })
            })
        })
        .collect();
    Setup::new("example", &example, &root, scripts)
        .start_with(validator)
        .await
}

/// A proof whose TTL ended, or from before a flush of the chain store, does not decide a later chase
/// where another server has a newer one, with CD set and not set. The control is a proof that did
/// not end, which the second chase reads with no question. Breaks: read a held reply past its TTL.
/// Read the TTL of a signature with no regard to its Original TTL.
/// Read one from before a flush.
#[tokio::test]
async fn a_held_proof_that_ended_leads_to_another_server() {
    for (end, expected, times) in [
        (End::Nothing, Validation::Insecure(Unsigned::Proved), [1, 0]),
        (End::Ttl, Validation::Bogus(Fault::DnskeyMissing), [1, 1]),
        (
            End::Original(0),
            Validation::Bogus(Fault::DnskeyMissing),
            [1, 1],
        ),
        (End::Flush, Validation::Bogus(Fault::DnskeyMissing), [1, 1]),
    ] {
        for checking_disabled in [false, true] {
            let lab = proof_that_ends(end, 2).await;
            let walked = lab
                .ask("a.child.example", RecordType::A, checking_disabled, None)
                .await
                .expect("an answer");
            assert_eq!(state(&walked), expected, "{end:?}");
            let asked = lab.times(SERVERS, "child.example", RecordType::DS);
            assert_eq!(asked, times, "{end:?}");
        }
    }
}

/// Where no other server is left, the held reply answers this walk all the same, and its server
/// hears the question once. The proof leaves no link. Break: read no doubtful held reply at all.
#[tokio::test]
async fn a_held_proof_that_ended_serves_where_no_server_is_left() {
    for end in [End::Ttl, End::Original(0), End::Flush] {
        for checking_disabled in [false, true] {
            let lab = proof_that_ends(end, 1).await;
            let walked = lab
                .ask("a.child.example", RecordType::A, checking_disabled, None)
                .await
                .unwrap_or_else(|error| panic!("{end:?}: {error}"));
            assert_eq!(state(&walked), Validation::Insecure(Unsigned::Proved));
            let asked = lab.times(SERVERS, "child.example", RecordType::DS);
            assert_eq!(asked, [1, 0], "{end:?}");
            let now = std::time::Instant::now();
            let link = lab.validator.chain.get(&name("child.example"), now);
            assert!(link.is_none(), "{end:?}");
        }
    }
}

/// A proof that serves again after its signed TTL ended gives no new link, although its records say
/// that they live longer. The first chase of the walk proves the child unsigned and leaves a link
/// for a second. The next chase comes after that, with no other server to ask. Break: read the TTL
/// of a signature with no regard to its Original TTL.
#[tokio::test]
async fn a_proof_past_its_signed_ttl_leaves_no_new_link() {
    let lab = proof_that_ends(End::Original(1), 1).await;
    let mut walk = Walk::new(Limits::default());
    let deadline = Instant::now() + Duration::from_secs(10);
    let link = || {
        let now = std::time::Instant::now();
        lab.validator.chain.get(&name("child.example"), now)
    };
    for owner in ["a.child.example", "b.child.example"] {
        let asked = question(owner, RecordType::A);
        let step = Step::Answered {
            records: vec![a(owner, ip(99))],
            evidence: tadoru_core::Evidence::default(),
        };
        let mut judging = Judging::new(&lab.validator, &asked.name, None);
        let arrived = std::time::Instant::now();
        let chase = judging
            .chase_of(&step, &asked, &name("example"), arrived, &None)
            .expect("an answer has a chase");
        let verdict = (lab.namespace.iteration)
            .validate(
                &mut walk,
                &mut judging,
                chase,
                step_records(&step),
                deadline,
            )
            .await
            .expect("a verdict");
        assert_eq!(
            verdict.validation,
            Validation::Insecure(Unsigned::Proved),
            "{owner}"
        );
        if owner == "a.child.example" {
            tokio::time::sleep(Duration::from_millis(1_100)).await;
        }
        assert!(link().is_none(), "{owner}");
    }
    let asked = lab.times(SERVERS, "child.example", RecordType::DS);
    assert_eq!(asked, [1, 0]);
}

/// A held reply charges the walk for its aliases on each read. So two uses of one alias pass a bound
/// of one, and the second one sends nothing. Break: do not charge a held reply.
#[tokio::test]
async fn a_held_reply_charges_its_aliases_again() {
    let (root, example) = (Signed::around_now("."), Signed::around_now("example"));
    let mut setup = Setup::new(
        "example",
        &example,
        &root,
        vec![Box::new(|query, qname, _| {
            (qname == "up.example").then(|| {
                answer(
                    query,
                    vec![cname("up.example", "child.example"), soa("child.example")],
                )
            })
        })],
    );
    setup.limits.aliases = 1;
    let lab = setup.start().await;
    let soa = question("up.example", RecordType::SOA);
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut walk = Walk::new(Limits {
        aliases: 1,
        ..Limits::default()
    });
    let iteration = &lab.namespace.iteration;
    let first = iteration
        .chain_reply(&mut walk, &lab.validator, &soa, None, deadline)
        .await
        .expect("the first use is within the bound");
    assert_eq!(first.message().answers.len(), 2);
    let sent = lab.heard.lock().unwrap().len();
    let second = iteration
        .chain_reply(&mut walk, &lab.validator, &soa, None, deadline)
        .await;
    assert!(
        matches!(second, Err(IterationError::Spent(Bound::Aliases))),
        "{second:?}"
    );
    assert_eq!(lab.heard.lock().unwrap().len(), sent);
}

/// The key set of `zone.example` that a server has for a question without the subnet, and the one
/// for a question with it, both signed.
fn two_key_sets(zone: &Signed) -> [Vec<Record<'static>>; 2] {
    let mut both = unsigned(zone.key_set());
    both.extend(unsigned(Signed::around_now("zone.example").key_set()));
    [zone.key_set(), zone.sign(both)]
}

/// An alias to the key set of its own zone, from a client whose subnet goes out. The chase of the
/// alias asks for the set without the subnet, and that reply does not keep the client from the set
/// for its subnet, which the other server has, with its SCOPE. Where the other server says nothing
/// useful, or there is none, the client has the plain set, with SCOPE 0. Breaks: read a held reply
/// that was asked for with another subnet. Keep the SCOPE of a reply that said nothing useful.
#[tokio::test]
async fn a_plain_reply_does_not_keep_a_client_from_the_set_for_its_subnet() {
    let (root, zone) = (Signed::around_now("."), Signed::around_now("zone.example"));
    let alias = zone.sign(vec![cname("alias.zone.example", "zone.example")]);
    for (servers, useful, records, scope) in [(2, true, 5, 24), (2, false, 4, 0), (1, true, 4, 0)] {
        let scripts = (0..servers)
            .map(|at| -> Script {
                let (alias, sets) = (alias.clone(), two_key_sets(&zone));
                Box::new(move |query, qname, qtype| {
                    let with = option_of(query).is_some();
                    Some(match (qname, qtype) {
                        ("alias.zone.example", _) => scoped(query, answer(query, alias.clone()), 0),
                        ("zone.example", RecordType::DNSKEY) if with && at == 1 && !useful => {
                            let mut failed = reply(query, false);
                            failed.set_rcode(Rcode::SERVFAIL);
                            scoped(query, failed, 24)
                        }
                        ("zone.example", RecordType::DNSKEY) => {
                            let set = sets[usize::from(with)].clone();
                            scoped(query, answer(query, set), 24)
                        }
                        _ => return None,
                    })
                })
            })
            .collect();
        let lab = Setup::new("zone.example", &zone, &root, scripts)
            .start()
            .await;
        let walked = lab
            .ask(
                "alias.zone.example",
                RecordType::DNSKEY,
                false,
                Some(client()),
            )
            .await
            .expect("an answer");
        let case = format!("{servers} servers, useful {useful}");
        assert_eq!(state(&walked), Validation::Secure, "{case}");
        assert_eq!(walked.reply.answers.len(), records, "{case}");
        let echoed = option_of(&walked.reply).expect("a SCOPE");
        assert_eq!(echoed.scope(), scope, "{case}");
    }
}

/// The SOA question of a client whose subnet goes out, for an unsigned zone on the server of its
/// signed parent. The chase asks the same question without the subnet. A held reply with SCOPE 0 is
/// good for every client, so it serves the chase. One with another SCOPE does not: the chase asks
/// the other server, and fails where there is none. Break: read a reply with a SCOPE for a question
/// without the subnet.
#[tokio::test]
async fn a_reply_with_a_scope_serves_no_question_without_the_subnet() {
    let (root, zone) = (Signed::around_now("."), Signed::around_now("zone.example"));
    let proof = no_ds(&zone, "zone.example", "child.zone.example", 300);
    for (servers, scope, served) in [(1, 0, true), (1, 24, false), (2, 24, true)] {
        let scripts = (0..servers)
            .map(|_| -> Script {
                let proof = proof.clone();
                Box::new(move |query, qname, qtype| {
                    Some(match (qname, qtype) {
                        ("child.zone.example", RecordType::DS) => nodata(query, proof.clone()),
                        ("child.zone.example", RecordType::SOA) => {
                            let set = vec![soa("child.zone.example")];
                            scoped(query, answer(query, set), scope)
                        }
                        _ => return None,
                    })
                })
            })
            .collect();
        let lab = Setup::new("zone.example", &zone, &root, scripts)
            .start()
            .await;
        let walked = lab
            .ask("child.zone.example", RecordType::SOA, false, Some(client()))
            .await;
        let case = format!("{servers} servers, SCOPE {scope}");
        assert_eq!(walked.is_ok(), served, "{case}");
        if let Ok(walked) = &walked {
            let proved = Validation::Insecure(Unsigned::Proved);
            assert_eq!(state(walked), proved, "{case}");
        }
        let heard = lab.heard.lock().unwrap();
        let asked: Vec<(&str, bool)> = (heard.iter())
            .filter(|(place, name, rtype, _)| {
                SERVERS.contains(place) && name == "child.zone.example" && *rtype == RecordType::SOA
            })
            .map(|(place, .., subnet)| (*place, *subnet))
            .collect();
        let expected = match servers {
            1 => vec![(SERVERS[0], true)],
            _ => vec![(SERVERS[0], true), (SERVERS[1], false)],
        };
        assert_eq!(asked, expected, "{case}");
    }
}
