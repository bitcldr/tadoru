//! The judgment of the replies of the servers of a parent.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use dns_proto::{Algorithm, DigestType, Ds, Name, Ttl};
use resolver::look::{
    Delegated, DsAnswer, DsTtl, ListedServer, ParentMissing, ParentReply, ParentServers, Unasked,
};
use signer::{
    DsSet, KeyFile, KeyMode, KeyRole, NewKeyAlgorithm, ParentServerSeen, RolloverState,
    SeenServers, SigningAlgorithm, StoredKey,
};
use tadoru_core::ParentShowed;

use super::{from_settings, parent_shown, showed};

fn address(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

fn ds(tag: u16) -> Ds<'static> {
    Ds::new(
        tag,
        Algorithm::ECDSAP256SHA256,
        DigestType::SHA256,
        vec![7; 32],
    )
}

fn reply(last: u8, answer: DsAnswer, referred: Option<DsAnswer>) -> ParentReply {
    ParentReply {
        address: address(last),
        ds: answer,
        referred,
        delegated: Delegated::Unknown,
        ttl: DsTtl::default(),
        has_spoken: true,
        all_asked: true,
    }
}

fn set(tags: &[u16]) -> ParentServerSeen {
    ParentServerSeen::Names(DsSet::new(tags.iter().map(|tag| ds(*tag)).collect()).unwrap())
}

fn of(shown: &super::ParentShown) -> Vec<(u8, ParentServerSeen)> {
    let last = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => ip.octets()[3],
        IpAddr::V6(_) => unreachable!(),
    };
    (shown.servers.servers.iter())
        .map(|(server, seen)| {
            assert_eq!(server.port(), 53);
            (last(server.ip()), seen.clone())
        })
        .collect()
}

/// Break: read one kind of answer as another one.
#[test]
fn each_answer_is_what_the_server_showed() {
    let replies = [
        reply(1, DsAnswer::Names(vec![ds(2), ds(1)]), None),
        reply(2, DsAnswer::Absent, None),
        reply(3, DsAnswer::AbsentUnsigned, None),
        reply(4, DsAnswer::Silent, None),
        reply(5, DsAnswer::Names(Vec::new()), None),
        reply(6, DsAnswer::Unjudged, None),
        reply(7, DsAnswer::TooMany, None),
    ];
    let shown = parent_shown(&replies, true, true);
    assert!(shown.servers.is_listed && shown.servers.is_ended);
    assert_eq!(
        of(&shown),
        [
            (1, set(&[1, 2])),
            (2, ParentServerSeen::Absent),
            (3, ParentServerSeen::AbsentUnsigned),
            (4, ParentServerSeen::Silent),
            (5, ParentServerSeen::Silent),
            (6, ParentServerSeen::Unjudged),
            (7, ParentServerSeen::TooMany),
        ]
    );
}

/// The two halves of "whole" stay apart, because a person can fill only the first one.
/// Break: take an address that the look did not ask in full for one with no answer.
#[test]
fn a_look_that_did_not_ask_an_address_in_full_did_not_end() {
    let mut replies = [
        reply(1, DsAnswer::Absent, None),
        reply(2, DsAnswer::Silent, None),
    ];
    let halves = |replies: &[ParentReply], is_listed, is_ended| {
        let servers = parent_shown(replies, is_listed, is_ended).servers;
        (servers.is_listed, servers.is_ended)
    };
    for half in [(true, true), (true, false), (false, true)] {
        assert_eq!(halves(&replies, half.0, half.1), half);
    }
    replies[1].all_asked = false;
    assert_eq!(halves(&replies, true, true), (true, false));
}

/// Break: judge the answer to the DS question alone, so an old DS in a referral is not seen.
#[test]
fn a_referral_that_says_another_thing_counts_too() {
    let same = DsAnswer::Names(vec![ds(1), ds(2)]);
    let replies = [
        reply(1, DsAnswer::Absent, Some(DsAnswer::Names(vec![ds(1)]))),
        reply(2, same, Some(DsAnswer::Names(vec![ds(2), ds(1)]))),
        reply(3, DsAnswer::Names(vec![ds(1)]), Some(DsAnswer::Silent)),
    ];
    assert_eq!(
        of(&parent_shown(&replies, true, true)),
        [
            (1, set(&[1])),
            (1, ParentServerSeen::Absent),
            (2, set(&[1, 2])),
            (3, ParentServerSeen::Silent),
            (3, set(&[1])),
        ]
    );
}

/// Breaks: take a set with too many records as silence. Read the DS question alone.
#[test]
fn a_set_with_too_many_records_is_seen_in_each_reply() {
    let replies = [
        reply(1, DsAnswer::TooMany, Some(DsAnswer::TooMany)),
        reply(2, DsAnswer::Absent, Some(DsAnswer::TooMany)),
        reply(3, DsAnswer::Absent, None),
    ];
    for (reply, is_so) in replies.iter().zip([true, true, false]) {
        let shown = parent_shown(std::slice::from_ref(reply), true, true);
        let mut seen = shown.servers.servers.iter();
        let has = seen.any(|(_, seen)| *seen == ParentServerSeen::TooMany);
        assert_eq!(has, is_so, "{reply:?}");
    }
    let shown = parent_shown(&replies, true, true);
    assert_eq!(of(&shown)[0], (1, ParentServerSeen::TooMany));
}

/// Break: take the first TTL, or lose that one is not known.
#[test]
fn the_largest_ttl_of_all_replies_counts() {
    let with = |last, seconds: Option<u32>, not_known| ParentReply {
        ttl: DsTtl {
            largest: seconds.and_then(Ttl::new),
            not_known,
        },
        ..reply(last, DsAnswer::Absent, None)
    };
    let known = [
        with(1, Some(60), false),
        with(2, Some(7_200), false),
        with(3, None, false),
        with(4, Some(30), false),
    ];
    let shown = parent_shown(&known, true, true);
    assert_eq!((shown.largest_ttl, shown.ttl_unknown), (Some(7_200), false));
    let unknown = [with(1, None, true), with(2, Some(60), false)];
    let shown = parent_shown(&unknown, true, true);
    assert_eq!((shown.largest_ttl, shown.ttl_unknown), (Some(60), true));
    let shown = parent_shown(&[], false, false);
    assert_eq!((shown.largest_ttl, shown.ttl_unknown), (None, false));
}

/// An address of the parent that this host cannot ask is a silent server, so a reader can name it. One
/// that gave a reply stays as it is, and so does the list with an address of the zone above.
/// Breaks: the address is left out. It stands beside its own reply.
#[test]
fn an_address_that_nobody_here_can_ask_is_silent() {
    let lacks = |last, why, is_above| ParentMissing {
        server: Name::from_text("a.test").unwrap(),
        address: Some(address(last)),
        why,
        is_above,
        has_answered: false,
    };
    let parent = ParentServers {
        zone: Name::from_text("test").unwrap(),
        servers: Vec::new(),
        missing: vec![
            lacks(1, Unasked::NoRoute, false),
            lacks(2, Unasked::Family, false),
            lacks(3, Unasked::Family, true),
            lacks(4, Unasked::NoApexSet, false),
        ],
    };
    let shown = parent_shown(&[reply(1, DsAnswer::Absent, None)], false, true);
    let shown = shown.with_unasked(&parent);
    let expected = [(1, ParentServerSeen::Absent), (2, ParentServerSeen::Silent)];
    assert_eq!(of(&shown), expected);
}

/// A key file with a key for each state, all of which a DS record can name.
fn file_of(states: &[RolloverState]) -> KeyFile {
    let keys = states.iter().map(|&state| key(state)).collect();
    file_with(keys)
}

fn key(state: RolloverState) -> StoredKey {
    StoredKey::generate(NewKeyAlgorithm::Ed25519, KeyRole::Csk, state).unwrap()
}

fn file_with(keys: Vec<StoredKey>) -> KeyFile {
    let apex = Name::from_text("example.test").unwrap();
    KeyFile::new(1, &apex, SigningAlgorithm::Ed25519, KeyMode::Csk, keys).unwrap()
}

/// The records of the keys `of` the file, and one of no key for `None`.
fn set_of(file: &KeyFile, of: &[Option<usize>]) -> ParentServerSeen {
    let records = of.iter().map(|at| match at {
        Some(at) => file.keys()[*at].key().ds(file.apex()).unwrap(),
        None => ds(1),
    });
    ParentServerSeen::Names(DsSet::new(records.collect()).unwrap())
}

/// What `servers` of a parent that is whole or not says of `file`.
fn says(file: &KeyFile, whole: bool, servers: Vec<ParentServerSeen>) -> ParentShowed {
    let servers = (1..)
        .map(|last| SocketAddr::new(address(last), 53))
        .zip(servers);
    let shown = super::ParentShown {
        servers: SeenServers {
            is_listed: whole,
            is_ended: true,
            servers: servers.collect(),
        },
        largest_ttl: None,
        ttl_unknown: false,
    };
    showed(&shown, file).unwrap()
}

/// During a change of a key, the parent holds the record of the old key, then both. Only the keys
/// whose record each server shows are named.
/// Breaks: a key of the file is enough for each key. One server with both is enough. The set is
/// compared by the tag.
#[test]
fn only_a_record_that_each_server_shows_is_in_place() {
    let file = file_of(&[RolloverState::Active, RolloverState::Incoming]);
    let tag = |at: usize| file.keys()[at].key().dnskey().key_tag();
    let (old, new) = (Some(0), Some(1));
    for (servers, tags) in [
        (vec![set_of(&file, &[old])], vec![tag(0)]),
        (vec![set_of(&file, &[new])], vec![tag(1)]),
        (vec![set_of(&file, &[old, new])], vec![tag(0), tag(1)]),
        (
            vec![set_of(&file, &[old]), set_of(&file, &[old, new])],
            vec![tag(0)],
        ),
        (
            vec![set_of(&file, &[old]), set_of(&file, &[new])],
            Vec::new(),
        ),
        (vec![set_of(&file, &[old, None])], vec![tag(0)]),
    ] {
        let said = says(&file, true, servers.clone());
        assert_eq!(said, ParentShowed::ThisKey(tags), "{servers:?}");
    }
    // A record with the tag of the key and another digest is none of it.
    let own = file.keys()[0].key().ds(file.apex()).unwrap();
    let digest = vec![0; own.digest().len()];
    let forged = Ds::new(own.key_tag(), own.algorithm(), own.digest_type(), digest);
    let forged = ParentServerSeen::Names(DsSet::new(vec![forged]).unwrap());
    assert_eq!(says(&file, true, vec![forged]), ParentShowed::Other);
}

/// Two keys of one tag stand in the answer by the tag alone, so it is named only where the records
/// of both are there.
/// Break: the tag is named for one of the two.
#[test]
fn a_tag_of_two_keys_is_in_place_with_both() {
    // A file takes one key of each state, so the two differ in that.
    let (mut active, mut incoming) = (BTreeMap::new(), BTreeMap::new());
    let (first, second) = loop {
        let next = key(RolloverState::Active);
        let tag = next.key().dnskey().key_tag();
        if let Some(other) = incoming.remove(&tag) {
            break (next, other);
        }
        active.insert(tag, next);
        let next = key(RolloverState::Incoming);
        let tag = next.key().dnskey().key_tag();
        if let Some(other) = active.remove(&tag) {
            break (other, next);
        }
        incoming.insert(tag, next);
    };
    let tag = first.key().dnskey().key_tag();
    let file = file_with(vec![first, second]);
    let one = says(&file, true, vec![set_of(&file, &[Some(0)])]);
    assert_eq!(one, ParentShowed::ThisKey(Vec::new()));
    let both = says(&file, true, vec![set_of(&file, &[Some(0), Some(1)])]);
    assert_eq!(both, ParentShowed::ThisKey(vec![tag]));
}

/// A set of another key is said from one server, in any look. That there is no record, or that this
/// key has one, needs each server.
/// Breaks: an incomplete look says that the record is in place or gone. A silent server is left out.
#[test]
fn what_needs_each_server_is_not_said_by_some() {
    let file = file_of(&[RolloverState::Active]);
    let own = || set_of(&file, &[Some(0)]);
    let foreign = || set_of(&file, &[None]);
    let tag = file.keys()[0].key().dnskey().key_tag();
    let absent = || ParentServerSeen::Absent;
    for (whole, servers, expected) in [
        (true, vec![own(), foreign()], ParentShowed::Other),
        (false, vec![foreign()], ParentShowed::Other),
        (
            true,
            vec![ParentServerSeen::Silent, foreign()],
            ParentShowed::Other,
        ),
        (true, vec![own()], ParentShowed::ThisKey(vec![tag])),
        (false, vec![own()], ParentShowed::Unknown),
        (true, vec![own(), absent()], ParentShowed::Unknown),
        (
            true,
            vec![own(), ParentServerSeen::Silent],
            ParentShowed::Unknown,
        ),
        (
            true,
            vec![own(), ParentServerSeen::TooMany],
            ParentShowed::Unknown,
        ),
        (
            true,
            vec![absent(), ParentServerSeen::AbsentUnsigned],
            ParentShowed::None,
        ),
        (false, vec![absent()], ParentShowed::Unknown),
        (
            true,
            vec![absent(), ParentServerSeen::Unjudged],
            ParentShowed::Unknown,
        ),
        (true, Vec::new(), ParentShowed::Unknown),
    ] {
        let said = says(&file, whole, servers.clone());
        assert_eq!(said, expected, "{whole} {servers:?}");
    }
}

/// A root hint of the settings is marked, listed or not. One that is built in, one of the zone above, and the
/// same address under the name of a server are not.
/// Breaks: each address of the root is marked. A hint that nobody could ask is left out. The address of a named
/// server is marked.
#[test]
fn an_address_of_the_settings_is_marked() {
    let root = Name::root();
    let listed = |name: &Name<'static>, addresses: Vec<IpAddr>| ListedServer {
        name: name.clone(),
        addresses,
        delegated: false,
        at_apex: false,
    };
    let missing = |last, is_above| ParentMissing {
        server: root.clone(),
        address: Some(address(last)),
        why: Unasked::Lookup,
        is_above,
        has_answered: false,
    };
    let servers = ParentServers {
        zone: root.clone(),
        servers: vec![
            listed(&root, vec![address(1), resolver::ROOT_HINTS[0]]),
            listed(&Name::from_text("a.test").unwrap(), vec![address(2)]),
        ],
        missing: vec![missing(3, false), missing(4, true)],
    };
    let expected = [1, 3, 4].map(|last| SocketAddr::new(address(last), 53));
    assert_eq!(from_settings(&servers), expected.into());
}
