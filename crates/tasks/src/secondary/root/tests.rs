//! The try of a local root: the order and the family of its sources and the words of its
//! refusals here, and the try against sources on loopback in `tries.rs`.

use std::net::{IpAddr, SocketAddr};

use resolver::zonemd::ZonemdDistrust;

use super::*;

// These tests make a local root through a hook of `config` that a build with debug assertions
// alone holds.
#[cfg(debug_assertions)]
mod follow;
#[cfg(debug_assertions)]
mod source;
#[cfg(debug_assertions)]
mod tries;

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The numbers that give each place of Fisher and Yates its own number, so no source moves.
fn unmoved(count: usize) -> impl FnMut() -> Option<u32> {
    let mut at = u32::try_from(count).unwrap();
    move || {
        at -= 1;
        Some(at)
    }
}

/// The built-in list keeps its order for numbers that move nothing, and takes another for other
/// numbers, with each source once. The listed order of a revision stays in `tries.rs`. Break: no
/// shuffle of the built-in list.
#[test]
fn the_built_in_list_takes_the_order_of_the_numbers() {
    let built_in: Vec<SocketAddr> = zone::copy::ROOT_SOURCES.to_vec();
    let mut kept = built_in.clone();
    let mut numbers = unmoved(kept.len());
    order(&mut kept, &mut numbers);
    assert_eq!(kept, built_in);

    let mut moved = built_in.clone();
    order(&mut moved, &mut || Some(0));
    assert_ne!(moved, built_in);
    // A draw of 0 at each place moves the first source to the end and each other one place up.
    assert_eq!(moved[15], built_in[0]);
    assert_eq!(moved[..15], built_in[1..]);
    let mut sorted = moved.clone();
    sorted.sort();
    let mut all = built_in.clone();
    all.sort();
    assert_eq!(sorted, all, "each source once");

    // The draw of the system holds each source once too.
    let mut drawn = built_in;
    order(&mut drawn, &mut random);
    drawn.sort();
    assert_eq!(drawn, all);
}

/// A draw that the system cannot make keeps the built-in list in the order that it came in, also
/// where the draw fails after the first places moved. Break: a failed draw taken as 0, which moves
/// the first source to the end at each try.
#[test]
fn a_draw_that_fails_keeps_the_list_as_it_came() {
    let built_in: Vec<SocketAddr> = zone::copy::ROOT_SOURCES.to_vec();
    let mut kept = built_in.clone();
    order(&mut kept, &mut || None);
    assert_eq!(kept, built_in);

    let mut draws = [Some(0), Some(0), None].into_iter();
    let mut late = built_in.clone();
    order(&mut late, &mut || draws.next().flatten());
    assert_eq!(late, built_in);
}

/// No address in `outbound_addresses` keeps every source. An address of one family skips the
/// sources of the other, and the order of the rest stays. A family with no source leaves none.
/// Break: the rule skipped.
#[test]
fn a_source_of_a_family_with_no_outbound_address_is_skipped() {
    let sources = vec![
        address("192.0.2.1:53"),
        address("[2001:db8::1]:53"),
        address("192.0.2.2:53"),
        address("[2001:db8::2]:53"),
    ];
    assert_eq!(reachable(sources.clone(), &[]), sources);
    let four: IpAddr = "198.51.100.7".parse().unwrap();
    assert_eq!(
        reachable(sources.clone(), &[four]),
        [address("192.0.2.1:53"), address("192.0.2.2:53")]
    );
    let six: IpAddr = "2001:db8:1::7".parse().unwrap();
    assert_eq!(
        reachable(sources.clone(), &[six]),
        [address("[2001:db8::1]:53"), address("[2001:db8::2]:53")]
    );
    assert_eq!(reachable(sources.clone(), &[four, six]), sources);
    let only_four = vec![address("192.0.2.1:53")];
    assert_eq!(reachable(only_four, &[six]), Vec::<SocketAddr>::new());
    assert!(NO_FAMILY.contains("outbound_addresses"), "{NO_FAMILY}");
}

/// The word of each refusal of the apex, as the table of the reasons of a refusal names it.
/// Break: two words swapped.
#[test]
fn each_distrust_of_the_apex_has_the_word_of_the_table() {
    let words = [
        (ZonemdDistrust::Keys(resolver::Unmatched::NoKey), "keys"),
        (
            ZonemdDistrust::Signature {
                rtype: dns_proto::RecordType::SOA,
                why: resolver::Unverified::Malformed,
            },
            "signature",
        ),
        (ZonemdDistrust::Missing, "missing"),
        (ZonemdDistrust::Unproved, "unproved"),
        (ZonemdDistrust::Clock, "clock"),
        (
            ZonemdDistrust::Budget(tadoru_core::CryptoLimit::Calls),
            "budget",
        ),
    ];
    for (distrust, word) in words {
        assert_eq!(apex_word(&distrust), word, "{distrust}");
    }
}
