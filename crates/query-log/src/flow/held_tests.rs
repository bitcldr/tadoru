//! A row as it waits: its columns under the switches of privacy, read at the intake and again at
//! the frame, and the bound of its bytes in a frame.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};

use super::held::Held;
use super::testing::NOW;
use crate::frame::{self, Body, Row};
use crate::testing::{client, facts, group, longest_name, longest_upstream, name, upstream};
use crate::{Privacy, QueryFacts, QueryRow, Source};

const NAMES_OFF: Privacy = Privacy {
    store_names: false,
    store_clients: true,
};

const CLIENTS_OFF: Privacy = Privacy {
    store_names: true,
    store_clients: false,
};

/// A row with every group of facts.
fn full(at: i64) -> QueryFacts<'static> {
    let mut facts = facts(at, 28, 2, Source::Forwarded);
    facts.name = Some(name("Host.Example."));
    facts.client = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)));
    facts.client_name = Some(client("kitchen"));
    facts.client_group = Some(group("kids"));
    facts.upstream = Some(upstream("192.0.2.1:53"));
    facts.block_rule = Some("ads.example".to_owned());
    facts.transport = Some(tadoru_core::Transport::Tls);
    facts
}

#[test]
fn a_row_holds_its_name_folded_and_each_group_of_facts() {
    let row = Held::of(
        &QueryRow::new(full(NOW), Privacy::STORE_ALL),
        Privacy::STORE_ALL,
    );
    let view = row.view(Privacy::STORE_ALL);
    assert_eq!(view.name, Some("host.example."));
    assert_eq!(view.upstream, Some("192.0.2.1:53"));
    assert_eq!(view.block_rule, Some("ads.example"));
    assert_eq!((view.qtype, view.rcode), (28, 2));
    let who = view.client.unwrap();
    assert_eq!(who.name, Some("kitchen"));
    assert_eq!(who.group, Some("kids"));
    assert_eq!(view.transport, Some(tadoru_core::Transport::Tls));
}

#[test]
fn a_switch_that_goes_off_before_the_frame_drops_its_group_there() {
    let row = Held::of(
        &QueryRow::new(full(NOW), Privacy::STORE_ALL),
        Privacy::STORE_ALL,
    );
    let view = row.view(NAMES_OFF);
    assert_eq!(
        (view.name, view.upstream, view.block_rule),
        (None, None, None)
    );
    assert!(view.client.is_some());
    let view = row.view(CLIENTS_OFF);
    assert_eq!(view.client, None);
    assert_eq!(
        (view.transport, view.via, view.block_group),
        (None, None, None)
    );
    assert_eq!(view.name, Some("host.example."));
}

#[test]
fn a_switch_that_is_off_at_the_intake_drops_its_group_there() {
    let row = Held::of(&QueryRow::new(full(NOW), Privacy::STORE_ALL), NAMES_OFF);
    assert_eq!(row.view(Privacy::STORE_ALL).name, None);
    let row = Held::of(&QueryRow::new(full(NOW), Privacy::STORE_ALL), CLIENTS_OFF);
    assert_eq!(row.view(Privacy::STORE_ALL).client, None);
}

#[test]
fn the_bytes_of_a_row_in_a_frame_bound_its_unpacked_body() {
    // The longest rows that the columns take, each text its own, so no dictionary shares one: a
    // frame of them stays below the bound of an unpacked body.
    let rows: Vec<Held> = (0..250u32)
        .map(|key| {
            let mut facts = full(NOW + i64::from(key));
            facts.name = Some(longest_name(key));
            facts.upstream = Some(longest_upstream());
            facts.block_rule = Some(format!("{key}{}", "r".repeat(crate::MAX_RULE_TEXT - 8)));
            facts.chain = Some(format!("{key}{}", "c".repeat(crate::MAX_CHAIN_TEXT - 8)));
            facts.path = Some(format!("{key}{}", "p".repeat(crate::MAX_PATH_TEXT - 8)));
            facts.extended_errors = Some(crate::testing::codes((0..64).collect()));
            let mut row = Held::of(
                &QueryRow::new(facts, Privacy::STORE_ALL),
                Privacy::STORE_ALL,
            );
            row.id = u64::from(key) + 1;
            row
        })
        .collect();
    let views: Vec<Row<'_>> = rows
        .iter()
        .map(|row| row.view(Privacy::STORE_ALL))
        .collect();
    let bytes = frame::write(0, &Body::Rows(views)).unwrap();
    let header = frame::Header::parse(&bytes).unwrap();
    let bound: usize = rows.iter().map(Held::encoded_bytes).sum();
    assert!(
        header.unpacked_len as usize <= bound,
        "{} past {bound}",
        header.unpacked_len
    );
    // A frame that the writer cuts at its bytes stays within what a frame takes.
    const { assert!(super::FLUSH_BYTES <= frame::MAX_UNPACKED) };
}
