//! What a client gets that asks for the key set of a signed zone before anything else asked about
//! that zone: the data with AD set where the chain proves the set, and else SERVFAIL, or the data
//! with AD clear where CD is set. By the walk from the root, and by a forwarder.

use super::*;
use std::net::{IpAddr, Ipv4Addr};

/// The server of the root, and the server of `example`.
const ROOT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const EXAMPLE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

/// The questions that the server of `example`, or the forwarder, heard, by name and type.
type Heard = Arc<Mutex<Vec<(String, RecordType)>>>;

/// What a server puts into its reply to the question of a name, in lower case, and a type.
type Script = dyn Fn(&mut Message<'static>, &str, RecordType) + Send + Sync;

/// A server on loopback over UDP, with AA set in each reply. It ends with its runtime.
async fn serve(heard: &Heard, script: Box<Script>) -> SocketAddr {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = udp.local_addr().unwrap();
    let heard = Arc::clone(heard);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone().into_owned();
            // The walk writes each name in a random case.
            let owner = question.name.to_string().to_ascii_lowercase();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            script(&mut reply, &owner, question.qtype);
            heard.lock().unwrap().push((owner, question.qtype));
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = udp.send_to(&out, from).await;
        }
    });
    socket
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(
        Name::from_text(owner).unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        rdata,
    )
}

/// A service that walks from a signed root to `example`, whose DS set is `ds` and whose server
/// answers `keys` to the question for its keys.
async fn walking(ds: Record<'static>, keys: Vec<Record<'static>>) -> (DnsService, Heard) {
    let heard = Heard::default();
    let root = resolver::testing::Signed::around_now(".");
    let anchor = root.anchor();
    let (root_keys, ds) = (root.key_set(), root.sign(vec![ds]));
    let server = Name::from_text("a.root-servers.net").unwrap();
    let servers = root.sign(vec![record(".", RData::Ns(server))]);
    // The root hears the question too, and refers it, so its questions are not counted.
    let at_root = serve(
        &Heard::default(),
        Box::new(move |reply, owner, qtype| match (owner, qtype) {
            (".", RecordType::NS) => {
                reply.answers = servers.clone();
                reply
                    .additionals
                    .push(record("a.root-servers.net", RData::A(ROOT)));
            }
            (".", RecordType::DNSKEY) => reply.answers = root_keys.clone(),
            ("example.", RecordType::DS) => reply.answers = ds.clone(),
            _ => {
                reply.flags = reply.flags.with_authoritative(false);
                let server = Name::from_text("ns.example").unwrap();
                reply.authorities = ds.clone();
                reply.authorities.push(record("example", RData::Ns(server)));
                reply
                    .additionals
                    .push(record("ns.example", RData::A(EXAMPLE)));
            }
        }),
    )
    .await;
    let at_example = serve(
        &heard,
        Box::new(move |reply, owner, qtype| {
            if (owner, qtype) == ("example.", RecordType::DNSKEY) {
                reply.answers = keys.clone();
            }
        }),
    )
    .await;
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(5)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![IpAddr::V4(ROOT)])
    .with_route(IpAddr::V4(ROOT), at_root)
    .with_route(IpAddr::V4(EXAMPLE), at_example);
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        dnssec: Some(validating(anchor)),
        ..settings()
    });
    (service, heard)
}

/// A service that forwards to an upstream with the same root and the same `example`.
async fn forwarding(ds: Record<'static>, keys: Vec<Record<'static>>) -> (DnsService, Heard) {
    let root = resolver::testing::Signed::around_now(".");
    let mut table = std::collections::HashMap::new();
    table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
    let example = "example.".to_string();
    table.insert((example.clone(), RecordType::DS), root.sign(vec![ds]));
    table.insert((example, RecordType::DNSKEY), keys);
    let (upstream, asked) = scripted_upstream(table).await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        dnssec: Some(validating(root.anchor())),
        ..settings()
    });
    (service, asked)
}

/// How many times it heard the question for the keys of `example`.
fn key_questions(heard: &Heard) -> usize {
    let heard = heard.lock().unwrap();
    let keys = ("example.".to_string(), RecordType::DNSKEY);
    heard.iter().filter(|question| **question == keys).count()
}

/// The question of a client for the keys of `example` with DO set, and with CD as given.
async fn asked_first(service: &DnsService, checking_disabled: bool) -> Message<'static> {
    let mut query = query_with_dnssec_ok(b"\x07example\x00", RecordType::DNSKEY);
    query[3] |= if checking_disabled { 0x10 } else { 0 };
    answer_from(service, &query).await
}

/// The code, the AD bit and the number of records that each client gets, for a key set that the
/// chain proves and for one that no DS record names. The server of the zone hears the question of
/// the walk once. The forwarder hears it twice, the second time for the chain, as before.
#[tokio::test]
async fn a_client_that_asks_for_a_key_set_first_gets_it() {
    let example = resolver::testing::Signed::around_now("example");
    let other = resolver::testing::Signed::around_now("example");
    for walks in [true, false] {
        for (proved, checking_disabled) in
            [(true, false), (true, true), (false, false), (false, true)]
        {
            let keys = if proved { &example } else { &other }.key_set();
            let (service, heard) = match walks {
                true => walking(example.ds(), keys).await,
                false => forwarding(example.ds(), keys).await,
            };
            let reply = asked_first(&service, checking_disabled).await;
            let got = (
                reply.rcode(),
                reply.flags.authentic_data(),
                reply.answers.len(),
            );
            let expected = match (proved, checking_disabled) {
                (true, _) => (Rcode::NOERROR, true, 2),
                (false, false) => (Rcode::SERVFAIL, false, 0),
                (false, true) => (Rcode::NOERROR, false, 2),
            };
            let case = format!("walks {walks}, proved {proved}, CD {checking_disabled}");
            assert_eq!(got, expected, "{case}");
            assert_eq!(key_questions(&heard), if walks { 1 } else { 2 }, "{case}");
        }
    }
}
