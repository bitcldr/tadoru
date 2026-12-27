//! The judgment of the replies of the servers of a parent.

use std::net::IpAddr;

use dns_proto::{Algorithm, DigestType, Ds, Name, Ttl};
use resolver::look::{
    Delegated, DsAnswer, DsTtl, ParentMissing, ParentReply, ParentServers, Unasked,
};
use signer::{DsSet, ParentServerSeen};

use super::parent_shown;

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
        assert_eq!(shown.has_too_many(), is_so, "{reply:?}");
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
