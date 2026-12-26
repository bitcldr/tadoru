//! A client that asks for the key set of a signed zone, on a chain store with no link of that zone.
//! The check of the answer needs the key set that the answer holds, and the walk asks each address
//! a question once.

use super::*;
use crate::chain::Link;
use crate::chase::testing::Signed;
use tadoru_core::Fault;

/// A signed root that refers `example`, with a DS set, to one server for each entry of `keys`, and
/// what each server answers to `example DNSKEY`. `ns1.example` leads, and the next one follows it.
struct Keys {
    namespace: Namespace,
    validator: Arc<Validator>,
    /// The DNSKEY questions that each server of `example` heard.
    heard: Vec<Arc<AtomicUsize>>,
    /// The questions that the root heard.
    root_heard: Arc<std::sync::Mutex<Vec<(String, RecordType)>>>,
    /// Whether the chain store is flushed while the walk waits for the key set.
    flushes: Arc<std::sync::atomic::AtomicBool>,
    _servers: Vec<FakeServer>,
}

impl Keys {
    async fn new(ds: Record<'static>, keys: Vec<Vec<Record<'static>>>) -> Self {
        Self::with_root(ds, keys, true, true).await
    }

    /// The same, where `referred` says whether a referral of the root holds the DS set, and
    /// `direct` whether the root answers the question for it. It refuses that question else.
    async fn with_root(
        ds: Record<'static>,
        keys: Vec<Vec<Record<'static>>>,
        referred: bool,
        direct: bool,
    ) -> Self {
        let root_zone = Signed::around_now(".");
        let root_keys = root_zone.key_set();
        let ds = root_zone.sign(vec![ds]);
        let names: Vec<(String, Ipv4Addr)> = (0..keys.len())
            .map(|at| (format!("ns{}.example", at + 1), ip(2 + at as u8)))
            .collect();
        let glue = names.clone();
        let root_heard: Arc<std::sync::Mutex<Vec<(String, RecordType)>>> = Arc::default();
        let noted = Arc::clone(&root_heard);
        let root = FakeServer::serve(Box::new(move |query| {
            noted.lock().unwrap().push(asked(query));
            Some(match asked(query) {
                (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
                (qname, RecordType::DS) if qname == "example" && direct => {
                    answer(query, ds.clone())
                }
                (qname, RecordType::DS) if qname == "example" => {
                    let mut refused = reply(query, false);
                    refused.set_rcode(Rcode::REFUSED);
                    refused
                }
                _ => {
                    let servers: Vec<(&str, Option<Ipv4Addr>)> = glue
                        .iter()
                        .map(|(server, address)| (server.as_str(), Some(*address)))
                        .collect();
                    let mut message = referral(query, "example", &servers);
                    if referred {
                        message.authorities.extend(ds.clone());
                    }
                    message
                }
            })
        }))
        .await;
        let validator = validator(root_zone.anchor());
        let flushes: Arc<std::sync::atomic::AtomicBool> = Arc::default();
        let mut servers = vec![root];
        let mut heard = Vec::new();
        for keys in keys {
            let count: Arc<AtomicUsize> = Arc::default();
            let counted = Arc::clone(&count);
            let (flushed, chain) = (Arc::clone(&flushes), Arc::clone(&validator.chain));
            let server = FakeServer::serve(Box::new(move |query| {
                Some(match asked(query) {
                    (qname, RecordType::DNSKEY) if qname == "example" => {
                        counted.fetch_add(1, Ordering::SeqCst);
                        if flushed.load(Ordering::SeqCst) {
                            chain.flush(&tadoru_core::cached::Flush::All);
                        }
                        answer(query, keys.clone())
                    }
                    (qname, RecordType::A) if qname == "www.example" => {
                        answer(query, vec![a("www.example", ip(9))])
                    }
                    _ => nxdomain(query, "example"),
                })
            }))
            .await;
            servers.push(server);
            heard.push(count);
        }
        let mut routes = vec![(ip(1), &servers[0])];
        routes.extend(
            names
                .iter()
                .zip(&servers[1..])
                .map(|((_, address), server)| (*address, server)),
        );
        let mut namespace = Namespace::new(&routes, Limits::default());
        // A hedge asks the second server too where the first one is slow, so it is off.
        namespace.iteration =
            (namespace.iteration.with_hedge(false)).with_validator(Arc::clone(&validator));
        // Each server after the first has a latency, so the first one, with none, leads.
        for (at, (_, address)) in names.iter().enumerate().skip(1) {
            namespace.iteration.health.record(
                IpAddr::V4(*address),
                Duration::from_millis(10 * at as u64),
                std::time::Instant::now(),
            );
        }
        Self {
            namespace,
            validator,
            heard,
            root_heard,
            flushes,
            _servers: servers,
        }
    }

    async fn ask(&self, qname: &str, qtype: RecordType, checking_disabled: bool) -> Walked {
        let request = Request {
            dnssec_ok: true,
            checking_disabled,
            ..Request::new(Question {
                name: name(qname),
                qtype,
                qclass: Class::IN,
            })
        };
        self.namespace
            .iteration
            .resolve(&request, Instant::now() + Duration::from_secs(3))
            .await
            .expect("the walk ends with an answer")
    }

    /// The link of `example` in the chain store.
    fn link(&self) -> Option<crate::chain::Proved> {
        self.validator
            .chain
            .get(&name("example"), std::time::Instant::now())
    }

    fn heard(&self) -> Vec<usize> {
        self.heard
            .iter()
            .map(|count| count.load(Ordering::SeqCst))
            .collect()
    }
}

fn state(walked: &Walked) -> Validation {
    walked.verdict.as_ref().expect("a verdict").validation
}

/// The records with no signature.
fn unsigned(records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    records
        .into_iter()
        .filter(|record| record.record_type() != RecordType::RRSIG)
        .collect()
}

/// The key set of a signed zone is Secure where it is the first question about that zone, with CD
/// set and not set, and its server hears the question once. The zone is then a link of the chain
/// store. Break: leave the answer out of what the chase heard, and the walk finds no server.
#[tokio::test]
async fn the_first_question_for_a_key_set_is_secure() {
    for checking_disabled in [false, true] {
        let example = Signed::around_now("example");
        let keys = Keys::new(example.ds(), vec![example.key_set()]).await;
        let walked = keys
            .ask("example", RecordType::DNSKEY, checking_disabled)
            .await;
        assert_eq!(state(&walked), Validation::Secure);
        assert_eq!(walked.reply.answers.len(), 2, "the key and its signature");
        assert_eq!(keys.heard(), [1]);
        assert!(matches!(
            keys.link().expect("a link").link(),
            Link::Secure { .. }
        ));
    }
}

/// A key set with no signature takes the question to the next server, whose signed set is Secure.
/// The first reply leaves no Bogus link that would decide the second one, and the DS set stays at
/// the cut, because the walk asks for it once. Breaks: store the Bogus link of the first reply.
/// Forget the DS set of the cut.
#[tokio::test]
async fn a_key_set_with_no_signature_asks_one_more_server() {
    let example = Signed::around_now("example");
    let keys = Keys::new(
        example.ds(),
        vec![unsigned(example.key_set()), example.key_set()],
    )
    .await;
    let walked = keys.ask("example", RecordType::DNSKEY, false).await;
    assert_eq!(state(&walked), Validation::Secure);
    assert_eq!(keys.heard(), [1, 1]);
}

/// The DS set of the referral passes its check, so a key set that fails under it asks the root for no
/// DS set. The root refuses that question here. The next server is asked all the same, and where
/// there is none, the client has the records with the verdict, also with CD set. Break: ask the
/// parent again where the keys failed.
#[tokio::test]
async fn a_key_set_that_fails_under_a_good_ds_set_asks_the_parent_nothing() {
    let example = Signed::around_now("example");
    let other = Signed::around_now("example");
    let bare = unsigned(example.key_set());
    let missing = Validation::Bogus(Fault::RrsigsMissing);
    let unnamed = Validation::Bogus(Fault::DnskeyMissing);
    for (sets, expected, records) in [
        (vec![bare.clone(), example.key_set()], Validation::Secure, 2),
        (vec![bare], missing, 1),
        (vec![other.key_set()], unnamed, 2),
    ] {
        for checking_disabled in [false, true] {
            let keys = Keys::with_root(example.ds(), sets.clone(), true, false).await;
            let walked = keys
                .ask("example", RecordType::DNSKEY, checking_disabled)
                .await;
            assert_eq!(state(&walked), expected);
            assert_eq!(walked.reply.answers.len(), records);
            let heard = keys.root_heard.lock().unwrap().clone();
            assert!(!heard.contains(&("example".to_owned(), RecordType::DS)));
        }
    }
}

/// A signed zone whose server answers the question for its keys with nothing is Bogus under a DS set
/// that passed its check. The parent gives no newer DS set for that, and it refuses the question
/// here. So a client that set CD has the records of the zone. Break: ask the parent again where the
/// key set is absent.
#[tokio::test]
async fn an_absent_key_set_asks_the_parent_nothing() {
    let example = Signed::around_now("example");
    for checking_disabled in [false, true] {
        let keys = Keys::with_root(example.ds(), vec![vec![]], true, false).await;
        let walked = keys
            .ask("www.example", RecordType::A, checking_disabled)
            .await;
        assert_eq!(state(&walked), Validation::Bogus(Fault::DnskeyMissing));
        assert_eq!(walked.reply.answers.len(), 1);
        let heard = keys.root_heard.lock().unwrap().clone();
        assert!(!heard.contains(&("example".to_owned(), RecordType::DS)));
    }
}

/// A key set that the chain does not prove is Bogus, with CD set and not set: one that no DS record
/// names, one with no signature, one with a signature of a key outside the set, one that another
/// key of the set signed, and one with a key that the signature does not cover. None leaves a link,
/// so a forged answer does not hold the zone Bogus. The control is the set of two keys that the key
/// of the DS set signed. Breaks: take a key that the DS set names with no check of its signature.
/// Let any key of the set sign it. Take every key where the DS set names none.
#[tokio::test]
async fn a_key_set_that_the_chain_does_not_prove_is_bogus() {
    let example = Signed::around_now("example");
    let other = Signed::around_now("example");
    let mut foreign = unsigned(example.key_set());
    foreign.extend(
        other
            .key_set()
            .into_iter()
            .filter(|record| record.record_type() == RecordType::RRSIG),
    );
    let mut both = unsigned(example.key_set());
    both.extend(unsigned(other.key_set()));
    let mut widened = example.key_set();
    widened.extend(unsigned(other.key_set()));
    for (what, set, fault) in [
        ("a key no DS names", other.key_set(), Fault::DnskeyMissing),
        (
            "no signature",
            unsigned(example.key_set()),
            Fault::RrsigsMissing,
        ),
        (
            "the signature of a key outside the set",
            foreign,
            Fault::DnskeyMissing,
        ),
        (
            "the signature of a key of the set that no DS names",
            other.sign(both.clone()),
            Fault::DnskeyMissing,
        ),
        (
            "a key the signature does not cover",
            widened,
            Fault::Signature,
        ),
    ] {
        for checking_disabled in [false, true] {
            let keys = Keys::new(example.ds(), vec![set.clone()]).await;
            let walked = keys
                .ask("example", RecordType::DNSKEY, checking_disabled)
                .await;
            assert_eq!(state(&walked), Validation::Bogus(fault), "{what}");
            assert_eq!(keys.heard(), [1], "{what}");
            assert!(keys.link().is_none(), "{what}");
        }
    }
    let keys = Keys::new(example.ds(), vec![example.sign(both)]).await;
    let walked = keys.ask("example", RecordType::DNSKEY, false).await;
    assert_eq!(state(&walked), Validation::Secure);
}

/// The link that the answer proves ends with the TTL of the answer from its arrival, as one of a
/// chain reply does, and not from the moment of the check. The answer here arrived 100 seconds
/// before its check. The chase asks for the DS set and for the keys of the root, and not for the
/// key set that it holds. Breaks: give the answer no bound. Count from now in place of the arrival.
#[tokio::test]
async fn the_link_of_a_key_set_ends_with_its_answer() {
    let root = Signed::around_now(".");
    let example = Signed::around_now("example");
    let validator = validator(root.anchor());
    let now = std::time::Instant::now() + Duration::from_secs(100);
    let arrived = now - Duration::from_secs(100);
    let asked = Question {
        name: name("example"),
        qtype: RecordType::DNSKEY,
        qclass: Class::IN,
    };
    let step = Step::Answered {
        records: example.key_set(),
        evidence: tadoru_core::Evidence::default(),
    };
    let judging = Judging::new(&validator, &asked.name, None);
    let mut chase = judging
        .chase_of(&step, &asked, &name("example"), arrived, &None)
        .expect("an answer has a chase");
    let anchors = validator.anchors.load();
    let negative = validator.negative.load_full();
    let chains = |_: &Name<'_>| &*validator.chain;
    let trust = Trust {
        anchors: &anchors,
        chains: &chains,
        cuts: None,
        wall: judging.wall,
        negative: &negative,
        system_time: judging.system_time,
        read_at: judging.read_at,
        support: validator.support,
        failure_ttl: validator.failure_ttl,
        seen: None,
    };
    let verdict = loop {
        let question = match chase.next(&trust, now) {
            Chased::Ask(question) => question,
            Chased::Done(verdict) => break verdict,
            Chased::Unresolvable => panic!("the chain has each reply"),
        };
        let records = match (question.name.is_root(), question.qtype) {
            (true, RecordType::DNSKEY) => root.key_set(),
            (false, RecordType::DS) => root.sign(vec![example.ds()]),
            other => panic!("the chase asks {other:?}"),
        };
        let query = Message::query(1, Opcode::QUERY, question.clone());
        chase.hear(&question, Some(&answer(&query, records)), None);
    };
    assert_eq!(verdict.validation, Validation::Secure);
    let link = validator.chain.get(&asked.name, now).expect("a link");
    // The key set has a TTL of 3600 seconds, and so do the DS set and the keys of the root, whose
    // time starts now.
    assert_eq!(link.expires_at(), arrived + Duration::from_secs(3_600));
}

/// A flush of the chain store while the walk waits for the key set drops the link that the answer
/// proves, and the answer is Secure all the same. Break: read the epoch of the store after the
/// reply.
#[tokio::test]
async fn a_flush_during_the_question_drops_the_link() {
    let example = Signed::around_now("example");
    let keys = Keys::new(example.ds(), vec![example.key_set()]).await;
    keys.flushes.store(true, Ordering::SeqCst);
    let walked = keys.ask("example", RecordType::DNSKEY, false).await;
    assert_eq!(state(&walked), Validation::Secure);
    assert!(keys.link().is_none());
    let root = keys
        .validator
        .chain
        .get(&Name::root(), std::time::Instant::now());
    assert!(root.is_some(), "the root was proved after the flush");
}

/// The key set of the root is Secure where it is the first question. Break: as for `example`.
#[tokio::test]
async fn the_first_question_for_the_keys_of_the_root_is_secure() {
    let example = Signed::around_now("example");
    let keys = Keys::new(example.ds(), vec![example.key_set()]).await;
    let walked = keys.ask(".", RecordType::DNSKEY, false).await;
    assert_eq!(state(&walked), Validation::Secure);
    assert_eq!(
        *keys.root_heard.lock().unwrap(),
        [(String::new(), RecordType::DNSKEY)]
    );
}

/// The DS set of a zone is judged with the keys of its parent, so the walk asks for it once, and
/// nothing asks the zone.
#[tokio::test]
async fn the_first_question_for_a_ds_set_is_secure() {
    for checking_disabled in [false, true] {
        let example = Signed::around_now("example");
        let keys = Keys::new(example.ds(), vec![example.key_set()]).await;
        let walked = keys.ask("example", RecordType::DS, checking_disabled).await;
        assert_eq!(state(&walked), Validation::Secure);
        assert_eq!(
            *keys.root_heard.lock().unwrap(),
            [
                ("example".to_owned(), RecordType::DS),
                (String::new(), RecordType::DNSKEY),
            ]
        );
        assert_eq!(keys.heard(), [0]);
    }
}

/// Where the referral holds no DS set, the first chase asks the root for it. The chase of the reply
/// of the next server reads the same reply, and the root hears the question once. Break: read no
/// held reply.
#[tokio::test]
async fn the_ds_set_that_the_first_chase_asked_for_serves_the_second_one() {
    let example = Signed::around_now("example");
    let sets = vec![unsigned(example.key_set()), example.key_set()];
    let keys = Keys::with_root(example.ds(), sets, false, true).await;
    let walked = keys.ask("example", RecordType::DNSKEY, false).await;
    assert_eq!(state(&walked), Validation::Secure);
    assert_eq!(keys.heard(), [1, 1]);
    let heard = keys.root_heard.lock().unwrap();
    let ds = ("example".to_owned(), RecordType::DS);
    assert_eq!(heard.iter().filter(|asked| **asked == ds).count(), 1);
}
