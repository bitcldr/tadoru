//! The codes of the warnings of a revision, and the list that the log and the answers read.

use std::path::PathBuf;

use dns_proto::{IpNet, Name, RecordType};
use zone::ZoneId;

use super::*;
use crate::notify::NotifyWarning;
use crate::transfer::{CatalogWarning, Family, Listed, Refusing, TransferWarning};

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn net(text: &str) -> IpNet {
    IpNet::parse(text).unwrap()
}

/// The word that a code is on the wire.
fn word(code: WarningCode) -> String {
    serde_json::to_value(code)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

/// Each case of the three kinds has its own code, and each code its word on the wire, which is
/// the snake case of the kind and the case. Breaks: rename a variant, which changes its word, or
/// map a case to the code of another, such as the ANAME of a member to the ANAME of a transfer.
#[test]
fn each_case_has_its_code_and_its_word() {
    let transfers = [
        (
            TransferWarning::WholeFamily {
                id: id("home"),
                family: Family::V4,
            },
            "transfer_whole_family",
        ),
        (
            TransferWarning::WideNetwork {
                id: id("home"),
                network: net("10.0.0.0/7"),
                family: Family::V4,
            },
            "transfer_wide_network",
        ),
        (
            TransferWarning::PastQueryFrom {
                id: id("home"),
                networks: Listed::of(vec![net("10.0.0.0/8")], 4),
            },
            "transfer_past_query_from",
        ),
        (
            TransferWarning::PastDescendants {
                id: id("home"),
                below: Listed::of(
                    vec![Refusing {
                        id: id("below"),
                        networks: Listed::of(vec![net("10.0.0.0/8")], 4),
                    }],
                    4,
                ),
            },
            "transfer_past_descendants",
        ),
        (TransferWarning::Aname { id: id("home") }, "transfer_aname"),
        (
            TransferWarning::Oversized {
                id: id("home"),
                owner: name("big.home.arpa."),
                rtype: RecordType::TXT,
                more: 0,
            },
            "transfer_oversized",
        ),
        (
            TransferWarning::UnheldKey {
                id: None,
                key: name("gone.example."),
            },
            "transfer_unheld_key",
        ),
        (
            TransferWarning::UnheldNotifyKey {
                id: Some(id("home")),
                key: name("gone.example."),
            },
            "transfer_unheld_notify_key",
        ),
    ];
    let catalogs = [
        (
            CatalogWarning::Refuses {
                id: id("member"),
                catalog: id("catalog"),
                networks: Listed::of(Vec::new(), 4),
            },
            "catalog_refuses",
        ),
        (
            CatalogWarning::Aname {
                id: id("member"),
                catalog: id("catalog"),
            },
            "catalog_aname",
        ),
        (
            CatalogWarning::Unread {
                catalog: id("catalog"),
            },
            "catalog_unread",
        ),
        (
            CatalogWarning::Renamed {
                catalog: id("catalog"),
                old: name("old.invalid."),
                new: name("new.invalid."),
            },
            "catalog_renamed",
        ),
    ];
    let notifies = [
        (
            NotifyWarning::Refused {
                id: id("home"),
                targets: Listed::of(vec!["192.0.2.53:53".parse().unwrap()], 4),
            },
            "notify_refused",
        ),
        (NotifyWarning::Aname { id: id("home") }, "notify_aname"),
        (
            NotifyWarning::NoSource {
                id: id("home"),
                family: Family::V6,
                targets: Listed::of(vec!["[2001:db8::53]:53".parse().unwrap()], 4),
            },
            "notify_no_source",
        ),
        (
            NotifyWarning::Wide {
                id: id("home"),
                ranges: Listed::of(vec![net("10.0.0.0/8")], 4),
            },
            "notify_wide",
        ),
    ];
    let mut said: Vec<(String, &str)> = Vec::new();
    said.extend(transfers.iter().map(|(case, w)| (word(case.code()), *w)));
    said.extend(catalogs.iter().map(|(case, w)| (word(case.code()), *w)));
    said.extend(notifies.iter().map(|(case, w)| (word(case.code()), *w)));
    let forward = crate::zones::update_forward::ForwardWarning::HeldKey {
        id: id("home"),
        key: name("admin.example."),
    };
    said.push((word(forward.code()), "forward_held_key"));
    for (got, want) in &said {
        assert_eq!(got, want);
    }
    let mut words: Vec<&String> = said.iter().map(|(got, _)| got).collect();
    words.sort_unstable();
    words.dedup();
    assert_eq!(words.len(), 17, "each code once");
}

/// A cut list keeps the first 64 in their order and counts the whole list, and a list of 64 or
/// fewer keeps all with no rest. Breaks: keep 65, keep the last ones, or count the shown ones alone.
#[test]
fn a_cut_list_keeps_the_first_and_counts_all() {
    let list = |count: usize| -> Vec<RevisionWarning> {
        (0..count)
            .map(|at| RevisionWarning {
                file: PathBuf::from(format!("zones/z{at}/zone.toml")),
                code: WarningCode::TransferWholeFamily,
                detail: format!("w{at}"),
            })
            .collect()
    };
    let cut = CappedWarnings::of(list(70));
    assert_eq!((cut.shown().len(), cut.total(), cut.rest()), (64, 70, 6));
    assert_eq!(cut.shown()[..], list(70)[..64]);
    let whole = CappedWarnings::of(list(64));
    assert_eq!((whole.shown().len(), whole.rest()), (64, 0));
    assert_eq!(CappedWarnings::of(Vec::new()).rest(), 0);
}
