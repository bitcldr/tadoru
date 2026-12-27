//! The judgment of the replies of the servers of a parent.

use std::net::IpAddr;

use dns_proto::{Algorithm, DigestType, Ds, Ttl};
use resolver::look::{Delegated, DsAnswer, LargestTtl, ParentReply};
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
        largest_ttl: LargestTtl::NoSet,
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
    ];
    let shown = parent_shown(&replies, true);
    assert!(shown.servers.whole);
    assert_eq!(
        of(&shown),
        [
            (1, set(&[1, 2])),
            (2, ParentServerSeen::Absent),
            (3, ParentServerSeen::AbsentUnsigned),
            (4, ParentServerSeen::Silent),
            (5, ParentServerSeen::Silent),
        ]
    );
    assert!(shown.too_many.is_empty());
    assert!(!parent_shown(&replies, false).servers.whole);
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
        of(&parent_shown(&replies, true)),
        [
            (1, set(&[1])),
            (1, ParentServerSeen::Absent),
            (2, set(&[1, 2])),
            (3, ParentServerSeen::Silent),
            (3, set(&[1])),
        ]
    );
}

/// Break: take a set with too many records as silence alone.
#[test]
fn a_set_with_too_many_records_is_named_once() {
    let replies = [
        reply(1, DsAnswer::TooMany, Some(DsAnswer::TooMany)),
        reply(2, DsAnswer::Absent, Some(DsAnswer::TooMany)),
        reply(3, DsAnswer::Absent, None),
    ];
    let shown = parent_shown(&replies, true);
    let at = |last| std::net::SocketAddr::new(address(last), 53);
    assert_eq!(shown.too_many, [at(1), at(2)]);
    assert_eq!(of(&shown)[0], (1, ParentServerSeen::Silent));
}

/// Break: take the first TTL, or lose that one is not known.
#[test]
fn the_largest_ttl_of_all_replies_counts() {
    let with = |last, largest_ttl| ParentReply {
        largest_ttl,
        ..reply(last, DsAnswer::Absent, None)
    };
    let signed = |seconds| LargestTtl::Signed(Ttl::new(seconds).unwrap());
    let known = [
        with(1, signed(60)),
        with(2, signed(7_200)),
        with(3, LargestTtl::NoSet),
        with(4, signed(30)),
    ];
    let shown = parent_shown(&known, true);
    assert_eq!((shown.largest_ttl, shown.ttl_unknown), (Some(7_200), false));
    let unknown = [with(1, LargestTtl::NotKnown), with(2, signed(60))];
    let shown = parent_shown(&unknown, true);
    assert_eq!((shown.largest_ttl, shown.ttl_unknown), (Some(60), true));
    let shown = parent_shown(&[], false);
    assert_eq!((shown.largest_ttl, shown.ttl_unknown), (None, false));
}
