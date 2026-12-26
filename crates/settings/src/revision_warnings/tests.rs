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
        (
            TransferWarning::UnheldPrimaryKey {
                id: id("home"),
                key: name("gone.example."),
            },
            "transfer_unheld_primary_key",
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
    assert_eq!(words.len(), 18, "each code once");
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

/// The join of a list of keys, a cut list and a list of held keys gives what a cut of the three
/// whole lists gives. With the middle list cut, the keys and the first of the middle show, and the
/// count holds all three: 3 keys, 70 others and 2 held show 64 and leave 11. With the middle list
/// whole, the held keys come after it. Breaks: count the shown entries of the middle alone, drop
/// the held keys where the middle is whole, or put the keys after the others.
#[test]
fn a_joined_list_keeps_the_order_of_the_parts_and_counts_them_all() {
    let list = |prefix: &str, count: usize| -> Vec<RevisionWarning> {
        (0..count)
            .map(|at| RevisionWarning {
                file: PathBuf::from("server.toml"),
                code: WarningCode::TransferWholeFamily,
                detail: format!("{prefix}{at}"),
            })
            .collect()
    };
    let whole = |parts: &[(&str, usize)]| -> CappedWarnings {
        CappedWarnings::of(
            parts
                .iter()
                .flat_map(|(prefix, count)| list(prefix, *count))
                .collect(),
        )
    };
    let joined = CappedWarnings::joined(
        list("k", 3),
        &CappedWarnings::of(list("w", 70)),
        list("h", 2),
    );
    assert_eq!(
        (joined.shown().len(), joined.total(), joined.rest()),
        (64, 75, 11)
    );
    assert_eq!(joined.shown()[..3], list("k", 3)[..]);
    assert_eq!(joined.shown()[3..], list("w", 61)[..]);
    assert_eq!(joined, whole(&[("k", 3), ("w", 70), ("h", 2)]));
    let small = CappedWarnings::joined(
        list("k", 3),
        &CappedWarnings::of(list("w", 5)),
        list("h", 2),
    );
    assert_eq!(small, whole(&[("k", 3), ("w", 5), ("h", 2)]));
    assert_eq!(small.shown()[8..], list("h", 2)[..]);
}

/// The list of an answer is the shown warnings, then `more` with its own words and the count of
/// the rest, then the exposures of the node, which the cap does not count. Where nothing is left,
/// no `more` comes. Breaks: put the exposures before the cap, count them in it, write the words
/// of the log in `more`, or give `more` where nothing is left.
#[test]
fn an_answer_lists_the_cap_then_more_then_the_exposures() {
    let warnings: Vec<RevisionWarning> = (0..70)
        .map(|at| RevisionWarning {
            file: PathBuf::from("server.toml"),
            code: WarningCode::TransferWholeFamily,
            detail: format!("w{at}"),
        })
        .collect();
    let raw: crate::raw::Node =
        toml::from_str("listen = [\"1.2.3.4:53\"]\nallow_recursion = [\"0.0.0.0/0\"]\n").unwrap();
    let node = crate::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    let list = answer_list(&CappedWarnings::of(warnings.clone()), &[], &node);
    assert_eq!(list.len(), 66, "{list:#?}");
    assert_eq!(list[..64], warnings[..64]);
    assert_eq!(
        list[64],
        RevisionWarning {
            file: PathBuf::from("server.toml"),
            code: WarningCode::More,
            detail: String::from(
                "6 more warnings about zone transfers, catalog zones, NOTIFY and forwarded \
                 updates are not listed one by one. Fix the ones above first"
            ),
        }
    );
    assert_eq!(
        list[65],
        RevisionWarning {
            file: PathBuf::from("node.toml"),
            code: WarningCode::ExposureOpenRecursion,
            detail: String::from(
                "allow_recursion holds every public IPv4 address, and 1.2.3.4:53 is a global \
                 address, so this server resolves for any machine of the internet there. Name \
                 your own networks in allow_recursion"
            ),
        }
    );
    let few = answer_list(&CappedWarnings::of(warnings[..3].to_vec()), &[], &node);
    assert_eq!(
        few.iter().map(|warning| warning.code).collect::<Vec<_>>(),
        [
            WarningCode::TransferWholeFamily,
            WarningCode::TransferWholeFamily,
            WarningCode::TransferWholeFamily,
            WarningCode::ExposureOpenRecursion
        ]
    );
}

/// Every code with its word on the wire, in the order of the enum. The answers of the API hold
/// the schema of `WarningCode` to [`WarningCode::ALL`], and this list holds `ALL` to the words.
const CODE_WORDS: &[(WarningCode, &str)] = &[
    (WarningCode::TransferWholeFamily, "transfer_whole_family"),
    (WarningCode::TransferWideNetwork, "transfer_wide_network"),
    (
        WarningCode::TransferPastQueryFrom,
        "transfer_past_query_from",
    ),
    (
        WarningCode::TransferPastDescendants,
        "transfer_past_descendants",
    ),
    (WarningCode::TransferAname, "transfer_aname"),
    (WarningCode::TransferOversized, "transfer_oversized"),
    (WarningCode::TransferUnheldKey, "transfer_unheld_key"),
    (
        WarningCode::TransferUnheldNotifyKey,
        "transfer_unheld_notify_key",
    ),
    (
        WarningCode::TransferUnheldPrimaryKey,
        "transfer_unheld_primary_key",
    ),
    (WarningCode::CatalogRefuses, "catalog_refuses"),
    (WarningCode::CatalogAname, "catalog_aname"),
    (WarningCode::CatalogUnread, "catalog_unread"),
    (WarningCode::CatalogRenamed, "catalog_renamed"),
    (WarningCode::CatalogUnsigned, "catalog_unsigned"),
    (
        WarningCode::CatalogMembersUnsigned,
        "catalog_members_unsigned",
    ),
    (WarningCode::NotifyRefused, "notify_refused"),
    (WarningCode::NotifyAname, "notify_aname"),
    (WarningCode::NotifyNoSource, "notify_no_source"),
    (WarningCode::NotifyWide, "notify_wide"),
    (WarningCode::ForwardHeldKey, "forward_held_key"),
    (
        WarningCode::TransferMixedChannels,
        "transfer_mixed_channels",
    ),
    (
        WarningCode::TransferUnprovenClient,
        "transfer_unproven_client",
    ),
    (WarningCode::TransferPlainCopy, "transfer_plain_copy"),
    (
        WarningCode::TransferNoEncryptedListener,
        "transfer_no_encrypted_listener",
    ),
    (WarningCode::BelowSigned, "below_signed"),
    (WarningCode::ZoneReachDefault, "zone_reach_default"),
    (WarningCode::ZoneReachUncovered, "zone_reach_uncovered"),
    (WarningCode::ExposurePrivateRange, "exposure_private_range"),
    (
        WarningCode::ExposureOpenRecursion,
        "exposure_open_recursion",
    ),
    (WarningCode::ExposureOpenBypass, "exposure_open_bypass"),
    (WarningCode::More, "more"),
];

/// [`WarningCode::ALL`] is the list of every code, in its order, and each code has its word on the
/// wire. Breaks: a code left out of `ALL`, two codes in another order, or a variant renamed.
#[test]
fn every_code_is_listed_with_its_word() {
    let codes: Vec<WarningCode> = CODE_WORDS.iter().map(|(code, _)| *code).collect();
    assert_eq!(codes, WarningCode::ALL);
    for (code, want) in CODE_WORDS {
        assert_eq!(word(*code), *want);
    }
}
