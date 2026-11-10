//! A walk that answers a later half of a chase across routes offers what its client question offers
//! (ADR-179, task 9g of `11-console-parity/06-transport-settings.md`).

use std::sync::Mutex;

use super::*;

/// The signed `example` of `signed_example`, with each server noting the size that each query
/// offered, in order.
async fn noting_example() -> (Arc<Mutex<Vec<u16>>>, Namespace, [FakeServer; 2]) {
    let root_zone = crate::chase::testing::Signed::around_now(".");
    let example = crate::chase::testing::Signed::around_now("example");
    let root_keys = root_zone.key_set();
    let ds = root_zone.sign(vec![example.ds()]);
    let offers: Arc<Mutex<Vec<u16>>> = Arc::default();
    let note = |offers: &Arc<Mutex<Vec<u16>>>, query: &Message<'_>| {
        let size = query.edns.as_ref().map_or(512, |edns| edns.payload_size);
        offers.lock().unwrap().push(size);
    };
    let noted = Arc::clone(&offers);
    let root = FakeServer::serve(Box::new(move |query| {
        note(&noted, query);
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
    let keys = example.key_set();
    let www = example.sign(vec![a("www.example", ip(9))]);
    let noted = Arc::clone(&offers);
    let zone = FakeServer::serve(Box::new(move |query| {
        note(&noted, query);
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname == "example" => answer(query, keys.clone()),
            (qname, RecordType::A) if qname == "www.example" => answer(query, www.clone()),
            _ => nxdomain(query, "example"),
        })
    }))
    .await;
    let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
    namespace.iteration = namespace
        .iteration
        .clone()
        .with_validator(validator(root_zone.anchor()));
    namespace.iteration.client = namespace.iteration.client.clone().with_payload_size(4096);
    (offers, namespace, [root, zone])
}

/// Handed the offer of a question that fell back, the walk of a later half offers 1232 to every
/// server, with a validator and without one. Without one, it gives the share back as it came;
/// with one, its chase counts on from it. Handed a new offer, it offers 4096. Breaks: build the
/// walk of the branch with a validator without `offering`, or call `resolve_traced` in the branch
/// without one, and that branch offers 4096.
#[tokio::test]
async fn a_walk_of_a_later_half_offers_what_its_question_offers() {
    let request = Request::new(Question {
        name: name("www.example"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    for (validates, fell_back) in [(true, true), (false, true), (true, false)] {
        let (offers, mut namespace, _servers) = noting_example().await;
        if !validates {
            namespace.iteration.validator = None;
        }
        let offer = Offer::default();
        if fell_back {
            assert!(offer.lost(4096));
        }
        let start = Share {
            asked: 3,
            ..Share::default()
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        let (walked, back) = namespace
            .iteration
            .resolve_sharing(&request, deadline, start, &offer, &mut Path::off())
            .await;
        let walked = walked.expect("a walk");
        assert_eq!(walked.reply.answers.len(), 2, "{validates}");
        match validates {
            true => assert!(back.asked > 3, "the chase counts on"),
            false => assert_eq!(back.asked, 3, "the share comes back as it came"),
        }
        let offers = offers.lock().unwrap().clone();
        let size = match fell_back {
            true => 1232,
            false => 4096,
        };
        assert!(!offers.is_empty());
        assert!(
            offers.iter().all(|offered| *offered == size),
            "{validates} {fell_back}: {offers:?}"
        );
    }
}
