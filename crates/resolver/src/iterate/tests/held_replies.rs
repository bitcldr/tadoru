//! One question twice in one walk: by the client and by the chase, by the chase of an alias and by
//! the walk to its target, or by two chases. The second one reads the reply that the walk holds,
//! and no server hears it.

use super::*;
use crate::chase::testing::Signed;
use dns_proto::{Nsec, TypeBitmap};
use tadoru_core::{Fault, NegativeAnchor, NegativeAnchors, Unsigned};

/// What the server of `example` answers to a question, or `None` for a name that does not exist.
type Script = dyn Fn(&Message<'_>, &str, RecordType) -> Option<Message<'static>> + Send + Sync;

/// A signed root that refers `example`, with its DS set, to one server, which holds every zone
/// below it too, with no referral.
struct Tree {
    namespace: Namespace,
    validator: Arc<Validator>,
    /// The questions that the server of `example` heard.
    heard: Arc<std::sync::Mutex<Vec<(String, RecordType)>>>,
    _servers: [FakeServer; 2],
}

impl Tree {
    async fn new(example: &Signed, script: Box<Script>) -> Self {
        let root_zone = Signed::around_now(".");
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
        let heard: Arc<std::sync::Mutex<Vec<(String, RecordType)>>> = Arc::default();
        let noted = Arc::clone(&heard);
        let keys = example.key_set();
        let zone = FakeServer::serve(Box::new(move |query| {
            let (qname, qtype) = asked(query);
            noted.lock().unwrap().push((qname.clone(), qtype));
            if (qname.as_str(), qtype) == ("example", RecordType::DNSKEY) {
                return Some(answer(query, keys.clone()));
            }
            Some(script(query, &qname, qtype).unwrap_or_else(|| nxdomain(query, "example")))
        }))
        .await;
        let validator = validator(root_zone.anchor());
        let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
        namespace.iteration = namespace.iteration.with_validator(Arc::clone(&validator));
        Self {
            namespace,
            validator,
            heard,
            _servers: [root, zone],
        }
    }

    async fn ask(
        &self,
        qname: &str,
        qtype: RecordType,
        checking_disabled: bool,
    ) -> Result<Walked, IterationError> {
        let request = Request {
            dnssec_ok: true,
            checking_disabled,
            ..Request::new(question(qname, qtype))
        };
        self.namespace
            .iteration
            .resolve(&request, Instant::now() + Duration::from_secs(3))
            .await
    }

    /// How often the server of `example` heard a question.
    fn times(&self, qname: &str, qtype: RecordType) -> usize {
        let heard = self.heard.lock().unwrap();
        let wanted = (qname.to_owned(), qtype);
        heard.iter().filter(|question| **question == wanted).count()
    }

    /// That the server of `example` heard no question twice.
    fn heard_each_once(&self) {
        let heard = self.heard.lock().unwrap();
        let once: std::collections::HashSet<_> = heard.iter().collect();
        assert_eq!(once.len(), heard.len(), "{heard:?}");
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

fn nsec(owner: &str, types: &[RecordType]) -> Record<'static> {
    let nsec = Nsec {
        next_domain_name: name("zz.example"),
        type_bit_maps: TypeBitmap::from_types(types),
    };
    Record::new(name(owner), Class::IN, ttl(300), RData::Nsec(nsec))
}

/// A reply with no answer, and `authorities`.
fn nodata(query: &Message<'_>, authorities: Vec<Record<'static>>) -> Message<'static> {
    let mut message = reply(query, true);
    message.authorities = authorities;
    message
}

const CUT: [RecordType; 3] = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];

/// The records with which `example` proves that `child.example` is a cut with no DS set.
fn no_ds(example: &Signed) -> Vec<Record<'static>> {
    let mut proof = example.sign(vec![soa("example")]);
    proof.extend(example.sign(vec![nsec("child.example", &CUT)]));
    proof
}

/// `child.example`, an unsigned zone on the server of `example`. It holds its SOA record, the aliases
/// `a` to `b`, `b` to `c` and `up` to the apex, each alone in its reply, and the address of `c`.
async fn unsigned_child() -> Tree {
    let example = Signed::around_now("example");
    let proof = no_ds(&example);
    Tree::new(
        &example,
        Box::new(move |query, qname, qtype| {
            Some(match (qname, qtype) {
                ("child.example", RecordType::DS) => nodata(query, proof.clone()),
                ("child.example", RecordType::SOA) => answer(query, vec![soa("child.example")]),
                ("child.example", RecordType::NS) => {
                    answer(query, vec![ns("child.example", "ns1.example")])
                }
                ("a.child.example", _) => {
                    answer(query, vec![cname("a.child.example", "b.child.example")])
                }
                ("b.child.example", _) => {
                    answer(query, vec![cname("b.child.example", "c.child.example")])
                }
                ("up.child.example", _) => {
                    answer(query, vec![cname("up.child.example", "child.example")])
                }
                ("c.child.example", RecordType::A) => {
                    answer(query, vec![a("c.child.example", ip(9))])
                }
                ("c.child.example", _) => nodata(query, vec![soa("child.example")]),
                ("void.child.example", _) => nodata(query, vec![]),
                _ => return None,
            })
        }),
    )
    .await
}

/// Every question about an unsigned zone on the server of its signed parent has its answer, with CD
/// set and not set, and the server hears no question twice: the SOA record of the zone, the SOA
/// question for an alias to the apex and for two aliases in a row, the address behind two aliases,
/// and the NS set. The chase asks the SOA question for each unsigned name. Break: read no held
/// reply.
#[tokio::test]
async fn a_question_about_an_unsigned_zone_below_a_signed_one_has_its_answer() {
    for (qname, qtype, records) in [
        ("child.example", RecordType::SOA, 1),
        ("up.child.example", RecordType::SOA, 2),
        ("a.child.example", RecordType::SOA, 2),
        ("a.child.example", RecordType::A, 3),
        ("child.example", RecordType::NS, 1),
    ] {
        for checking_disabled in [false, true] {
            let tree = unsigned_child().await;
            let walked = tree.ask(qname, qtype, checking_disabled).await;
            let walked = walked.unwrap_or_else(|error| panic!("{qname} {qtype}: {error}"));
            assert_eq!(
                state(&walked),
                Validation::Insecure(Unsigned::Proved),
                "{qname} {qtype}"
            );
            assert_eq!(walked.reply.answers.len(), records, "{qname} {qtype}");
            tree.heard_each_once();
        }
    }
}

/// A reply that holds nothing at all names no zone, so the signed zone above decides, and it is Bogus
/// where that zone proves nothing of the name. The client has that verdict and not a failure of the
/// walk, and the server hears the question once. Break: read no held reply.
#[tokio::test]
async fn a_denial_that_names_no_zone_takes_the_state_of_the_zone_above() {
    let tree = unsigned_child().await;
    let walked = tree.ask("void.child.example", RecordType::SOA, true).await;
    let walked = walked.expect("a verdict");
    assert_eq!(state(&walked), Validation::Bogus(Fault::NsecMissing));
    assert_eq!(tree.times("void.child.example", RecordType::SOA), 1);
}

/// An SOA record that somebody put in the place of the signed one stays Bogus, with CD set and not
/// set: the zone above does not prove that its zone is unsigned. The proof is absent, not signed,
/// signed by another key, or it says that the name is no cut, or the zone has a DS set. Break: take
/// the zone that an SOA record names as unsigned.
#[tokio::test]
async fn a_forged_soa_record_in_a_signed_zone_stays_bogus() {
    let example = Signed::around_now("example");
    let other = Signed::around_now("example");
    let child = Signed::around_now("child.example");
    let bare = vec![soa("example"), nsec("child.example", &CUT)];
    let mut inside = example.sign(vec![soa("example")]);
    let types = [RecordType::A, RecordType::RRSIG, RecordType::NSEC];
    inside.extend(example.sign(vec![nsec("child.example", &types)]));
    for (what, answers, proof) in [
        ("no proof", vec![], vec![soa("example")]),
        ("a proof with no signature", vec![], bare),
        ("a proof of another key", vec![], no_ds(&other)),
        ("a proof of no cut", vec![], inside),
        ("a DS set", example.sign(vec![child.ds()]), vec![]),
    ] {
        for checking_disabled in [false, true] {
            let (answers, proof, keys) = (answers.clone(), proof.clone(), child.key_set());
            let tree = Tree::new(
                &example,
                Box::new(move |query, qname, qtype| {
                    Some(match (qname, qtype) {
                        ("child.example", RecordType::SOA) => {
                            answer(query, vec![soa("child.example")])
                        }
                        ("child.example", RecordType::DNSKEY) => answer(query, keys.clone()),
                        ("child.example", RecordType::DS) => {
                            let mut message = nodata(query, proof.clone());
                            message.answers = answers.clone();
                            message
                        }
                        _ => return None,
                    })
                }),
            )
            .await;
            let walked = tree
                .ask("child.example", RecordType::SOA, checking_disabled)
                .await;
            let walked = walked.unwrap_or_else(|error| panic!("{what}: {error}"));
            assert!(
                matches!(state(&walked), Validation::Bogus(_)),
                "{what}: {:?}",
                state(&walked)
            );
            assert_eq!(walked.reply.answers.len(), 1, "{what}");
            assert_eq!(tree.times("child.example", RecordType::SOA), 1, "{what}");
        }
    }
}

/// An alias, alone in its reply, to the key set or the DS set that its own chain needs, has the set
/// that it leads to. The chase of the alias asks for the set first, and the walk goes to the same
/// question. A key set that the DS set does not name stays Bogus that way. Break: read no held
/// reply.
#[tokio::test]
async fn an_alias_to_a_set_of_its_own_chain_has_the_set() {
    for (qname, qtype, target, bad) in [
        ("alias.example", RecordType::DNSKEY, "example", false),
        ("alias.sub.example", RecordType::DNSKEY, "example", false),
        (
            "alias.sub.example",
            RecordType::DNSKEY,
            "sub.example",
            false,
        ),
        ("alias.sub.example", RecordType::DS, "sub.example", false),
        ("alias.sub.example", RecordType::DNSKEY, "sub.example", true),
    ] {
        for checking_disabled in [false, true] {
            let example = Signed::around_now("example");
            let sub = Signed::around_now("sub.example");
            let of = if qname == "alias.example" {
                &example
            } else {
                &sub
            };
            let alias = of.sign(vec![cname(qname, target)]);
            let ds = example.sign(vec![sub.ds()]);
            let keys = match bad {
                true => Signed::around_now("sub.example").key_set(),
                false => sub.key_set(),
            };
            let tree = Tree::new(
                &example,
                Box::new(move |query, asked, asked_type| {
                    Some(match (asked, asked_type) {
                        ("sub.example", RecordType::DS) => answer(query, ds.clone()),
                        ("sub.example", RecordType::DNSKEY) => answer(query, keys.clone()),
                        (name, _) if name == qname => answer(query, alias.clone()),
                        _ => return None,
                    })
                }),
            )
            .await;
            let walked = tree.ask(qname, qtype, checking_disabled).await;
            let case = format!("{qname} {qtype} to {target}, bad {bad}");
            let walked = walked.unwrap_or_else(|error| panic!("{case}: {error}"));
            let expected = match bad {
                true => Validation::Bogus(Fault::DnskeyMissing),
                false => Validation::Secure,
            };
            assert_eq!(state(&walked), expected, "{case}");
            assert_eq!(walked.reply.answers.len(), 4, "{case}");
            assert_eq!(tree.times(target, qtype), 1, "{case}");
        }
    }
}

/// A chain question that reads a held reply is bound by the time that reply arrived and by the epoch
/// of the chain store before it was asked for. So a flush since then leaves it no link. A walk that
/// starts again asks the server again. Breaks: count the TTL from the second question. Read the
/// epoch at the second question. Keep the held replies where the walk starts again.
#[tokio::test]
async fn a_held_reply_keeps_its_arrival_and_its_epoch() {
    let tree = unsigned_child().await;
    let iteration = &tree.namespace.iteration;
    let soa = question("child.example", RecordType::SOA);
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut walk = Walk::new(Limits::default());
    let mut replies = Vec::new();
    for again in [false, false, true] {
        if again {
            walk.start_again();
        }
        let reply = iteration
            .chain_reply(&mut walk, &tree.validator, &soa, None, deadline)
            .await
            .expect("a reply");
        assert_eq!(reply.message().answers.len(), 1);
        replies.push(reply);
        tokio::time::sleep(Duration::from_millis(5)).await;
        if replies.len() == 1 {
            tree.validator.chain.flush(&tadoru_core::cached::Flush::All);
        }
    }
    let [first, held, asked] = &replies[..] else {
        panic!("three replies")
    };
    // The first one counts from the end of its walk, a moment after its arrival.
    assert!(held.expires_at() <= first.expires_at());
    assert!(!held.bound().epoch().holds(), "the flush came after it");
    assert!(asked.expires_at() > first.expires_at());
    assert!(asked.bound().epoch().holds());
    assert_eq!(tree.times("child.example", RecordType::SOA), 2);
}

/// An SOA record names a zone, and the chain then judges that zone as any other. A DS set that the
/// parent signed and whose algorithms this server does not know makes it Insecure, with CD set and
/// not set. Break: call every zone Bogus that has a DS set and no key this server can use.
#[tokio::test]
async fn an_soa_record_of_a_zone_with_an_unknown_algorithm_is_insecure() {
    let example = Signed::around_now("example");
    let RData::Ds(ds) = Signed::around_now("child.example").ds().rdata else {
        panic!("a DS record")
    };
    let unknown = dns_proto::Ds::new(
        ds.key_tag(),
        dns_proto::Algorithm::new(200),
        ds.digest_type(),
        ds.digest().to_vec(),
    );
    let set = example.sign(vec![Record::new(
        name("child.example"),
        Class::IN,
        ttl(300),
        RData::Ds(unknown),
    )]);
    for checking_disabled in [false, true] {
        let set = set.clone();
        let tree = Tree::new(
            &example,
            Box::new(move |query, qname, qtype| {
                Some(match (qname, qtype) {
                    ("child.example", RecordType::SOA) => answer(query, vec![soa("child.example")]),
                    ("child.example", RecordType::DS) => answer(query, set.clone()),
                    _ => return None,
                })
            }),
        )
        .await;
        let walked = tree
            .ask("child.example", RecordType::SOA, checking_disabled)
            .await
            .expect("an answer");
        assert_eq!(state(&walked), Validation::Insecure(Unsigned::Algorithm));
    }
}

/// An SOA record that names a zone under a negative trust anchor makes the answer Insecure by the
/// choice of the operator, although the parent signed a DS set for that zone. The anchor covers the
/// name asked too, so the chase asks nothing. The control has no such anchor and is Bogus. Break:
/// read no negative trust anchor, neither for the owner of a set nor for a zone.
#[tokio::test]
async fn an_soa_record_of_a_zone_with_a_negative_anchor_is_insecure() {
    let example = Signed::around_now("example");
    let ds = example.sign(vec![Signed::around_now("child.example").ds()]);
    for (anchored, expected) in [
        (true, Validation::Insecure(Unsigned::Operator)),
        (false, Validation::Bogus(Fault::DnskeyMissing)),
    ] {
        for checking_disabled in [false, true] {
            let ds = ds.clone();
            let tree = Tree::new(
                &example,
                Box::new(move |query, qname, qtype| {
                    Some(match (qname, qtype) {
                        ("child.example", RecordType::SOA) => {
                            answer(query, vec![soa("child.example")])
                        }
                        ("child.example", RecordType::DS) => answer(query, ds.clone()),
                        ("child.example", RecordType::DNSKEY) => nodata(query, vec![]),
                        _ => return None,
                    })
                }),
            )
            .await;
            if anchored {
                let until = std::time::SystemTime::now() + Duration::from_secs(3600);
                let anchor = NegativeAnchor::new(name("child.example"), until, None, false);
                let anchors = NegativeAnchors::new(vec![anchor]);
                tree.validator.negative.store(Arc::new(anchors));
            }
            let walked = tree
                .ask("child.example", RecordType::SOA, checking_disabled)
                .await
                .expect("an answer");
            assert_eq!(state(&walked), expected, "anchored {anchored}");
        }
    }
}
