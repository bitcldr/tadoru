use std::collections::HashMap;
use std::sync::Arc;

use dns_proto::{Nsec, Serial, TypeBitmap};
use tadoru_core::ClockGate;
use tokio::sync::Semaphore;

use super::*;
use crate::chase::Validator;
use crate::chase::testing::Signed;
use crate::look::parent::is_in_full;
use crate::look::server::{heard, in_place};

const APEX: &str = "child.parent.test";

/// What a server says to the question with this number, counted from 0.
type Says = Box<dyn Fn(usize, &Message<'_>) -> Option<Message<'static>> + Send>;

/// A change of a reply before it goes out.
type Edit = fn(&mut Message<'static>);

/// A server on loopback, with how many questions it heard.
struct Scripted {
    at: SocketAddr,
    heard: Arc<AtomicU32>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Scripted {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn scripted(says: Says) -> Scripted {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let at = socket.local_addr().expect("an address");
    let heard = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&heard);
    let task = tokio::spawn(async move {
        let mut buffer = vec![0_u8; 4096];
        let mut number = 0;
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let query = Message::parse(&buffer[..len]).expect("a question");
            count.fetch_add(1, Ordering::SeqCst);
            if let Some(reply) = says(number, &query) {
                let mut wire = Vec::new();
                reply.write(&mut wire).expect("a reply");
                let _ = socket.send_to(&wire, from).await;
            }
            number += 1;
        }
    });
    Scripted { at, heard, task }
}

/// A server that answers each question from `server`.
async fn plain(server: Server) -> Scripted {
    scripted(Box::new(move |_, query| Some(server.reply(query)))).await
}

fn validator(confirmed: bool) -> Arc<Validator> {
    let far = Duration::from_secs(86_400);
    let ahead = if confirmed { Duration::ZERO } else { far };
    let clock = ClockGate::new(std::time::UNIX_EPOCH, Instant::now(), ahead);
    if confirmed {
        clock.witness();
    }
    Arc::new(Validator {
        anchors: Arc::new(crate::anchors::Anchors::new(
            Signed::around_now(".").anchor(),
        )),
        chain: Arc::new(crate::chain::Chain::default()),
        clock: Arc::new(clock),
        grace_names: Vec::new(),
        negative: Arc::default(),
        support: crate::keys::Support::default(),
        failure_ttl: Duration::from_secs(60),
        aggressive: true,
    })
}

fn key() -> Signed {
    Signed::around_now(APEX)
}

fn key_records(keys: &[&Signed]) -> Vec<Record<'static>> {
    let of = |key: &&Signed| record(APEX, RData::Dnskey(key.dnskey.clone()));
    keys.iter().map(of).collect()
}

fn nsec() -> Vec<Record<'static>> {
    let types = [RecordType::SOA, RecordType::NSEC, RecordType::RRSIG];
    let nsec = Nsec {
        next_domain_name: name(APEX),
        type_bit_maps: TypeBitmap::from_types(&types),
    };
    vec![record(APEX, RData::Nsec(nsec))]
}

/// `records` with one signature by each of `by`.
fn signed(records: Vec<Record<'static>>, by: &[&Signed]) -> Vec<Record<'static>> {
    let signatures: Vec<_> = by
        .iter()
        .map(|key| key.signature(records.clone(), 3_600))
        .collect();
    [records, signatures].concat()
}

/// A server of the zone with the DNSKEY set `keys`, where each of `by` signs each set.
fn zone(keys: &[&Signed], by: &[&Signed]) -> Server {
    let records = [
        signed(vec![soa(APEX)], by),
        signed(key_records(keys), by),
        signed(nsec(), by),
    ];
    Server::default().holds(APEX, records.concat())
}

struct Asked {
    /// The replies of each server, in their order.
    replies: HashMap<SocketAddr, Vec<ServerReply>>,
    delivery: Delivery,
}

impl Asked {
    /// The last reply of `server`.
    fn last(&self, server: &Scripted) -> &ServerReply {
        self.replies[&server.at].last().expect("a reply")
    }
}

async fn ask_with(
    servers: &[SocketAddr],
    own: &[&Signed],
    (confirmed, sends, time): (bool, u32, Duration),
) -> Asked {
    let client = UpstreamClient::new().with_timeout(Duration::from_millis(500));
    let walk = Iteration::new(client, Arc::new(Delegations::default()), Limits::default())
        .with_validator(validator(confirmed));
    let question = ServerQuestion {
        apex: name(APEX),
        denial: ApexDenial::Nsec,
        keys: own.iter().map(|key| key.dnskey.clone()).collect(),
    };
    let (asked, mut received) = ServersToAsk::new(servers.iter().copied());
    let budget = LookBudget::new(sends);
    // The reader reads nothing until the look ends.
    let delivery = walk
        .server_answers(asked, &question, &budget, Instant::now() + time)
        .await
        .expect("a validator");
    let mut replies: HashMap<SocketAddr, Vec<ServerReply>> = HashMap::new();
    while let Some(reply) = received.recv().await {
        replies.entry(reply.server).or_default().push(reply);
    }
    for of_one in replies.values() {
        let last = of_one.iter().filter(|reply| reply.last).count();
        assert!(last == 1 && of_one.last().is_some_and(|reply| reply.last));
    }
    assert_eq!(replies.len(), servers.len(), "a last reply of each server");
    Asked { replies, delivery }
}

const LONG: Duration = Duration::from_secs(20);

async fn ask(server: &Scripted, own: &[&Signed]) -> ServerReply {
    let asked = ask_with(&[server.at], own, (true, LOOK_SENDS, LONG)).await;
    asked.last(server).clone()
}

/// Whether `signed` was tried in full and has these signers, in any order.
fn by<T>(signed: Option<&SignedBy<T>>, keys: &[&Signed]) -> bool {
    signed.is_some_and(|signed| {
        signed.ended
            && signed.keys.len() == keys.len()
            && keys.iter().all(|key| signed.keys.contains(&key.dnskey))
    })
}

/// Breaks: the SOA before the DNSKEY question keeps the signers of the key file alone. The second SOA
/// is not asked. The scan ends at the first signature.
#[tokio::test]
async fn each_answer_names_each_key_that_signed_it() {
    let (own, new, other) = (key(), key(), key());
    let all = [&own, &new, &other];
    let server = plain(zone(&all, &all)).await;
    let reply = ask(&server, &[&own, &new]).await;
    assert_eq!((reply.heard, reply.clock), (Heard::Authority, true));
    for soa in &reply.soa {
        assert!(by(soa.as_ref(), &all), "{soa:?}");
        assert_eq!(soa.as_ref().map(|soa| soa.what), Some(Serial::new(1)));
    }
    assert!(by(reply.denial.as_ref(), &all), "{reply:?}");
    let KeysReply::Set(keys) = &reply.keys else {
        panic!("{reply:?}")
    };
    assert!(by(Some(keys), &all), "{keys:?}");
    assert_eq!(keys.what.len(), 3);
    assert_eq!(server.heard.load(Ordering::SeqCst), 4);
}

/// A second SOA with another serial is there beside the first one.
/// Break: the first answer stands for both.
#[tokio::test]
async fn both_serials_of_one_look_are_there() {
    let own = key();
    let later = {
        let mut later = soa(APEX);
        if let RData::Soa(soa) = &mut later.rdata {
            soa.serial = Serial::new(2);
        }
        Server::default().holds(APEX, signed(vec![later], &[&own]))
    };
    let first = zone(&[&own], &[&own]);
    let says = move |number, query: &Message<'_>| {
        let from = if number == 3 { &later } else { &first };
        Some(from.reply(query))
    };
    let reply = ask(&scripted(Box::new(says)).await, &[&own]).await;
    let serials = reply.soa.map(|soa| soa.map(|soa| soa.what.value()));
    assert_eq!(serials, [Some(1), Some(2)]);
}

/// Only a key of the question makes an answer valid, whatever the server says that its keys are.
/// Break: the keys of the answer make it valid.
#[tokio::test]
async fn an_answer_that_only_a_key_of_the_server_signed_is_missing() {
    let (own, other) = (key(), key());
    let server = plain(zone(&[&other], &[&other])).await;
    let reply = ask(&server, &[&own]).await;
    assert_eq!((&reply.soa, &reply.denial), (&[None, None], &None));
    assert_eq!(reply.keys, KeysReply::Foreign);
    assert_eq!(reply.heard, Heard::Authority);
}

/// The look ends between "no DNSKEY set" and the second SOA: the reader has it at once, and the last
/// reply has it too.
/// Breaks: one reply for each server, at its end. The end of the time empties the reply.
#[tokio::test]
async fn an_answer_is_with_the_reader_before_the_next_question() {
    let own = key();
    let mut unsigned = zone(&[], &[]);
    unsigned.mute.push((APEX, RecordType::NSEC));
    let says = move |_, query: &Message<'_>| {
        let muted = query.questions[0].qtype == RecordType::NSEC;
        (!muted).then(|| unsigned.reply(query))
    };
    let server = scripted(Box::new(says)).await;
    let short = (true, LOOK_SENDS, Duration::from_millis(800));
    let asked = ask_with(&[server.at], &[&own], short).await;
    let replies = &asked.replies[&server.at];
    assert_eq!(replies[0].keys, KeysReply::Missing);
    assert_eq!(replies[1].keys, KeysReply::NoSet);
    assert!(!replies[1].last);
    let last = asked.last(&server);
    assert_eq!(
        (&last.keys, last.heard),
        (&KeysReply::NoSet, Heard::Authority)
    );
}

/// One set above one bound each, and the largest one inside it.
/// Breaks: the signatures are not counted. The keys are not counted. A list is cut at its bound.
#[tokio::test]
async fn a_set_above_a_bound_is_missing() {
    let own = key();
    let with_signatures = |count: u32| {
        let records = vec![soa(APEX)];
        let one = |at| own.signature(records.clone(), 3_600 + at);
        let signatures: Vec<_> = (0..count).map(one).collect();
        Server::default().holds(APEX, [records.clone(), signatures].concat())
    };
    for (count, is_there) in [(8, true), (9, false)] {
        let reply = ask(&plain(with_signatures(count)).await, &[&own]).await;
        assert_eq!(by(reply.soa[0].as_ref(), &[&own]), is_there, "{count}");
        assert_eq!(reply.soa[1].is_some(), is_there, "{count}");
    }
    let others: Vec<Signed> = (0..16).map(|_| key()).collect();
    for (count, is_there) in [(15, true), (16, false)] {
        let mut keys = vec![&own];
        keys.extend(&others[..count]);
        let reply = ask(&plain(zone(&keys, &[&own])).await, &[&own]).await;
        assert_eq!(matches!(reply.keys, KeysReply::Set(_)), is_there, "{count}");
        assert_eq!(reply.keys == KeysReply::Unjudged, !is_there, "{count}");
        assert!(by(reply.soa[0].as_ref(), &[&own]), "{count}");
    }
}

/// The key set of a server is with the reader before the first SOA is judged again with its keys.
/// Until then the scan of that SOA did not end.
/// Breaks: both go out together. The scan with the keys of the question alone counts as ended.
#[tokio::test]
async fn the_key_set_goes_out_before_the_first_soa_is_judged_again() {
    let (own, other) = (key(), key());
    let server = plain(zone(&[&own, &other], &[&own, &other])).await;
    let asked = ask_with(&[server.at], &[&own], (true, LOOK_SENDS, LONG)).await;
    let replies = &asked.replies[&server.at];
    assert_eq!(replies.len(), 5);
    assert!(matches!(replies[1].keys, KeysReply::Set(_)));
    let soa = replies[1].soa[0].as_ref().expect("an answer");
    assert_eq!((soa.keys.len(), soa.ended), (1, false));
    assert!(
        by(replies[2].soa[0].as_ref(), &[&own, &other]),
        "{replies:?}"
    );
}

/// The keys of a DNSKEY set that no key of the question signed are no signers of the other sets.
/// Break: the keys of the answer count before the set is judged.
#[tokio::test]
async fn the_keys_of_a_foreign_set_sign_nothing() {
    let (own, other) = (key(), key());
    let records = [
        signed(vec![soa(APEX)], &[&own, &other]),
        signed(key_records(&[&own, &other]), &[&other]),
        signed(nsec(), &[&own, &other]),
    ];
    let server = plain(Server::default().holds(APEX, records.concat())).await;
    let reply = ask(&server, &[&own]).await;
    assert_eq!(reply.keys, KeysReply::Foreign);
    for soa in &reply.soa {
        assert!(by(soa.as_ref(), &[&own]), "{soa:?}");
    }
    assert!(by(reply.denial.as_ref(), &[&own]), "{reply:?}");
}

/// A DNSKEY set that the server signs with keys of its own, or with none, is an older copy of the zone
/// for all that this server knows. A scan that did not end can lack a key of the question, so the set
/// is there with that scan. Under a clock that nobody confirmed it is not judged.
/// Breaks: the set of other keys is missing. A scan that did not end gives it. The clock is not read.
#[tokio::test]
async fn a_key_set_that_no_known_key_signed_is_foreign() {
    let own = key();
    let (one, two) = twins();
    let set = key_records(&[&one, &two]);
    let holds = |by: usize| {
        let signatures = (0..by).map(|at| one.signature(set.clone(), 3_600 + at as u32));
        Server::default().holds(APEX, [set.clone(), signatures.collect()].concat())
    };
    // Each signature needs two calls where the second key of the tag is tried too, and one set has
    // eight.
    for (by, is_foreign) in [(0, true), (2, true), (5, false)] {
        let server = plain(holds(by)).await;
        let reply = ask(&server, &[&own]).await;
        assert_eq!(reply.keys == KeysReply::Foreign, is_foreign, "{by}");
        if let KeysReply::Set(set) = &reply.keys {
            assert!(!set.ended, "{set:?}");
        }
        let blind = (false, LOOK_SENDS, LONG);
        let asked = ask_with(&[server.at], &[&own], blind).await;
        assert_eq!(asked.last(&server).keys, KeysReply::Unjudged, "{by}");
    }
}

/// Work that outlives its caller holds its place until it ends.
/// Break: the place goes free when the caller stops waiting.
#[tokio::test]
async fn a_job_holds_its_place_until_it_ends() {
    static PLACES: Semaphore = Semaphore::const_new(1);
    let within = |millis| tokio::time::Instant::now() + Duration::from_millis(millis);
    let (starts, started) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let work = move || {
        let _ = starts.send(());
        held.recv().is_ok()
    };
    let caller = tokio::spawn(in_place(&PLACES, within(60_000), work));
    started.await.expect("the job runs");
    caller.abort();
    assert!(caller.await.is_err());
    assert_eq!(PLACES.available_permits(), 0);
    assert_eq!(in_place(&PLACES, within(50), || true).await, None);
    release.send(()).expect("the job runs");
    assert_eq!(in_place(&PLACES, within(60_000), || true).await, Some(true));
}

/// Two keys with one tag.
fn twins() -> (Signed, Signed) {
    let mut by_tag: HashMap<u16, Signed> = HashMap::new();
    loop {
        let next = key();
        if let Some(one) = by_tag.remove(&next.dnskey.key_tag()) {
            return (one, next);
        }
        by_tag.insert(next.dnskey.key_tag(), next);
    }
}

/// The first SOA is judged again with the keys of the server, and one of them makes that scan stop
/// at its bound before the old key. What the first scan found stays.
/// Breaks: the second judgment takes the place of the first. The end of the first one counts.
#[tokio::test]
async fn an_old_signer_of_the_first_soa_stays() {
    let (own, twin) = twins();
    // A third key with the tag takes one of the calls.
    let old = loop {
        let old = key();
        if old.dnskey.key_tag() != own.dnskey.key_tag() {
            break old;
        }
    };
    let records = vec![soa(APEX)];
    let mut signatures: Vec<_> = (0..4)
        .map(|at| own.signature(records.clone(), 3_600 + at))
        .collect();
    signatures.push(old.signature(records.clone(), 3_600));
    let keys = signed(key_records(&[&own, &twin, &old]), &[&own]);
    let server = Server::default().holds(APEX, [records, signatures, keys].concat());
    let reply = ask(&plain(server).await, &[&own, &old]).await;
    let first = reply.soa[0].as_ref().expect("an answer");
    assert!(first.keys.contains(&old.dnskey) && first.keys.contains(&own.dnskey));
    assert_eq!((first.keys.len(), first.ended), (2, false));
    let second = reply.soa[1].as_ref().expect("an answer");
    assert_eq!((second.keys.len(), second.ended), (1, false));
}

/// Where the DNSKEY answer is lost or too large, the signers are those of the question alone, and
/// the reply has no set, so a reader can tell.
/// Break: a set above the bound still gives its keys.
#[tokio::test]
async fn with_no_key_set_the_signers_are_those_of_the_question() {
    let (own, other) = (key(), key());
    let others: Vec<Signed> = (0..15).map(|_| key()).collect();
    let mut keys = vec![&own, &other];
    keys.extend(&others);
    let large = zone(&keys, &[&own, &other]);
    let small = zone(&[&own, &other], &[&own, &other]);
    let lost = move |_, query: &Message<'_>| {
        let is_lost = query.questions[0].qtype == RecordType::DNSKEY;
        (!is_lost).then(|| small.reply(query))
    };
    for (server, expected) in [
        (plain(large).await, KeysReply::Unjudged),
        (scripted(Box::new(lost)).await, KeysReply::Missing),
    ] {
        let reply = ask(&server, &[&own]).await;
        assert_eq!(reply.keys, expected);
        for soa in &reply.soa {
            assert!(by(soa.as_ref(), &[&own]), "{soa:?}");
        }
        assert!(by(reply.denial.as_ref(), &[&own]), "{reply:?}");
    }
}

/// Five signatures by a key that shares its tag with another one need ten calls, and one set has
/// eight. The signer that was found stays, and the answer says that the scan did not end.
/// Break: a scan that was cut reads as one that ended.
#[tokio::test]
async fn a_scan_that_did_not_end_says_so() {
    let (one, two) = twins();
    let records = vec![soa(APEX)];
    let signatures = (0..5).map(|at| one.signature(records.clone(), 3_600 + at));
    let server = [records.clone(), signatures.collect()].concat();
    let server = plain(Server::default().holds(APEX, server)).await;
    let reply = ask(&server, &[&one, &two]).await;
    let soa = reply.soa[1].as_ref().expect("an answer");
    assert_eq!((soa.keys.len(), soa.ended), (1, false));
}

/// What does not have the shape of an answer is missing, and an absence is only one with its bits.
/// Breaks: AA is not read. A referral or a CNAME counts as "no DNSKEY set".
#[tokio::test]
async fn a_reply_that_is_no_answer_is_missing() {
    let own = key();
    let usual = || zone(&[&own], &[&own]);
    let edited = |edit: Edit| {
        let server = zone(&[], &[]);
        move |_: usize, query: &Message<'_>| {
            let mut reply = server.reply(query);
            edit(&mut reply);
            Some(reply)
        }
    };
    let mut lame = usual();
    for qtype in [RecordType::SOA, RecordType::DNSKEY, RecordType::NSEC] {
        lame.lame.push((APEX, qtype));
    }
    let lame = ask(&plain(lame).await, &[&own]).await;
    assert_eq!(lame.heard, Heard::Other);
    assert_eq!(lame.soa, [None, None]);
    assert_eq!(lame.keys, KeysReply::Missing);

    let denied = |_: &mut Message<'static>| {};
    let gone = |reply: &mut Message<'static>| reply.set_rcode(Rcode::NXDOMAIN);
    let bare = |reply: &mut Message<'static>| reply.authorities.clear();
    let alias = |reply: &mut Message<'static>| {
        reply.answers = vec![record(APEX, RData::Cname(name("other.test")))];
    };
    let referral = |reply: &mut Message<'static>| {
        reply.authorities = vec![ns(APEX, "ns.test")];
    };
    let rows: [(&str, Edit, KeysReply); 5] = [
        ("denied", denied, KeysReply::NoSet),
        ("gone", gone, KeysReply::NoSet),
        ("bare", bare, KeysReply::NoSet),
        ("alias", alias, KeysReply::Missing),
        ("referral", referral, KeysReply::Missing),
    ];
    for (what, edit, expected) in rows {
        let reply = ask(&scripted(Box::new(edited(edit))).await, &[&own]).await;
        assert_eq!(reply.keys, expected, "{what}");
    }
}

/// Breaks: each reply with no data reads as REFUSED. A question that did not go out reads as
/// silence. One silent question hides an answer to another one, or an answer hides a question that
/// did not go out.
#[tokio::test]
async fn the_reply_says_how_far_the_server_answered() {
    let own = key();
    let code = |rcode: Rcode| {
        Box::new(move |_: usize, query: &Message<'_>| {
            let mut reply = Message::response_to(query, 1232).into_owned();
            reply.set_rcode(rcode);
            Some(reply)
        }) as Says
    };
    for (rcode, expected) in [
        (Rcode::REFUSED, Heard::Refused),
        (Rcode::NOTAUTH, Heard::Refused),
        (Rcode::SERVFAIL, Heard::Other),
        (Rcode::NOERROR, Heard::Other),
    ] {
        let reply = ask(&scripted(code(rcode)).await, &[&own]).await;
        assert_eq!(
            (reply.heard, reply.all_asked),
            (expected, true),
            "{rcode:?}"
        );
    }
    let silent = scripted(Box::new(|_, _| None)).await;
    let reply = ask(&silent, &[&own]).await;
    assert_eq!((reply.heard, reply.all_asked), (Heard::NoReply, true));
    assert_eq!(silent.heard.load(Ordering::SeqCst), 4 * TRIES);

    let short = (true, LOOK_SENDS, Duration::from_millis(1_250));
    let cut = ask_with(&[silent.at], &[&own], short).await;
    let reply = cut.last(&silent);
    assert_eq!((reply.heard, reply.all_asked), (Heard::NotAsked, false));

    let usual = zone(&[&own], &[&own]);
    let first = move |number, query: &Message<'_>| (number == 0).then(|| usual.reply(query));
    let first = scripted(Box::new(first)).await;
    let reply = ask(&first, &[&own]).await;
    assert_eq!((reply.heard, reply.all_asked), (Heard::Authority, true));
    assert!(reply.soa[0].is_some() && reply.soa[1].is_none());

    // The budget has a send for the first question alone.
    let server = plain(zone(&[&own], &[&own])).await;
    let asked = ask_with(&[server.at], &[&own], (true, 1, LONG)).await;
    let reply = asked.last(&server);
    assert_eq!((reply.heard, reply.all_asked), (Heard::Authority, false));
    assert!(reply.soa[0].is_some());
}

/// A server with no route is apart from one that the look did not get to.
/// Breaks: no route reads as a question that did not go out. A question that nobody tried reads as
/// silence.
#[test]
fn no_route_is_not_the_end_of_the_look() {
    for (reply, expected, is_whole) in [
        (NoReply::NoRoute, Heard::NoRoute, true),
        (NoReply::Silent, Heard::NoReply, true),
        (NoReply::Closed, Heard::Closed, true),
        (NoReply::Useless, Heard::Other, true),
        (NoReply::Spent, Heard::NotAsked, false),
        (NoReply::Untried, Heard::NotAsked, false),
    ] {
        let reply = Err(reply);
        assert_eq!(heard(&reply), expected, "{reply:?}");
        assert_eq!(is_in_full(&reply), is_whole, "{reply:?}");
    }
}

/// Breaks: judge a signature under a clock that nobody confirmed, or drop "no DNSKEY set" with it. A
/// server that gives nothing to judge, or that no question went to, hides the clock.
#[tokio::test]
async fn under_an_unconfirmed_clock_no_signature_counts() {
    let own = key();
    let blind = (false, LOOK_SENDS, LONG);
    let server = plain(zone(&[&own], &[&own])).await;
    let asked = ask_with(&[server.at], &[&own], blind).await;
    let reply = asked.last(&server);
    assert!(!reply.clock);
    assert_eq!((&reply.soa, &reply.denial), (&[None, None], &None));
    assert_eq!(reply.keys, KeysReply::Unjudged);

    let unsigned = plain(zone(&[], &[])).await;
    let asked = ask_with(&[unsigned.at], &[&own], blind).await;
    assert_eq!(asked.last(&unsigned).keys, KeysReply::NoSet);

    let refuses = |_, query: &Message<'_>| {
        let mut reply = Message::response_to(query, 1232).into_owned();
        reply.set_rcode(Rcode::REFUSED);
        Some(reply)
    };
    let refuses = scripted(Box::new(refuses)).await;
    let asked = ask_with(&[refuses.at], &[&own], blind).await;
    let reply = asked.last(&refuses);
    assert_eq!((reply.heard, reply.clock), (Heard::Refused, false));
    let late = (false, LOOK_SENDS, Duration::ZERO);
    let asked = ask_with(&[refuses.at], &[&own], late).await;
    let reply = asked.last(&refuses);
    assert_eq!((reply.heard, reply.clock), (Heard::NotAsked, false));
}

/// More servers than places, and a budget for fewer: each gets a last reply, and no send is above
/// the budget.
/// Breaks: a server that was not asked has no reply. A question takes nothing from the budget.
#[tokio::test]
async fn each_server_gets_a_last_reply_inside_the_budget() {
    let own = key();
    let mut servers = Vec::new();
    for _ in 0..12 {
        servers.push(plain(zone(&[&own], &[&own])).await);
    }
    let at: Vec<SocketAddr> = servers.iter().map(|server| server.at).collect();
    let heard = || -> u32 {
        let each = servers.iter().map(|one| one.heard.load(Ordering::SeqCst));
        each.sum()
    };
    let whole = ask_with(&at, &[&own], (true, LOOK_SENDS, LONG)).await;
    assert_eq!((whole.delivery, heard()), (Delivery::Whole, 48));
    let asked = ask_with(&at, &[&own], (true, 10, LONG)).await;
    assert_eq!(asked.delivery, Delivery::Whole);
    assert!(heard() - 48 <= 10, "{}", heard());
    let short = |server: &&Scripted| asked.last(server).soa[1].is_none();
    assert!(servers.iter().filter(short).count() >= 9);
}

/// The time ends while silent servers hold each place, so no question goes to the last one.
/// Break: a server that no place was free for has no reply.
#[tokio::test]
async fn a_server_that_never_had_a_place_gets_a_reply() {
    let own = key();
    let mut servers = Vec::new();
    for _ in 0..=AT_ONCE {
        servers.push(scripted(Box::new(|_, _| None)).await);
    }
    let at: Vec<SocketAddr> = servers.iter().map(|server| server.at).collect();
    let short = (true, LOOK_SENDS, Duration::from_millis(300));
    let asked = ask_with(&at, &[&own], short).await;
    let waits = |server: &&Scripted| server.heard.load(Ordering::SeqCst) == 0;
    let waited: Vec<_> = servers.iter().filter(waits).collect();
    assert_eq!(waited.len(), 1);
    let reply = asked.last(waited[0]);
    assert_eq!((reply.heard, reply.all_asked), (Heard::NotAsked, false));
}
