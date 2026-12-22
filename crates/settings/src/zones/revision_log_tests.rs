//! The log of the warnings of a revision, line for line: the lines of each kind, their order, and
//! the line that counts what the cap leaves out. These pin the log as it was before the warnings
//! became a list that the answers of the API read too.

use super::catalog_member_tests::{catalog, primary, set_ok, snapshot};
use super::*;

/// The rules of `[zones]` of each test: every address may ask, and one network may transfer. A
/// NOTIFY goes to `192.0.2.53`, which the rules refuse.
const SERVER: &str = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\nnotify = [\"192.0.2.53\"]\n\
                      [[zones.transfer.allow]]\nfrom = [\"198.51.100.0/24\"]\n";

/// Rules of a zone of its own that hold every address of IPv4.
const OPEN: &str = "[[transfer.allow]]\nfrom = [\"0.0.0.0/0\"]\n";

/// Each line that `run` logs at the level of a warning, whole, with no timestamp and no colour: the
/// level, the target, the words and the fields.
fn lines(run: impl FnOnce()) -> Vec<String> {
    let logged = tests::logged(run);
    let plain = strip_colour(&logged);
    plain
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let line = line.trim_start();
            // The first word is the timestamp.
            line.split_once(' ')
                .map_or(line, |(_, rest)| rest)
                .trim_start()
                .to_string()
        })
        .collect()
}

/// `text` without the escape sequences of colour that the format of the log can write.
fn strip_colour(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for end in chars.by_ref() {
                if end.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// An empty key set, so a rule that names a key names one that the server does not hold.
fn no_keys() -> tadoru_core::TsigKeys {
    tadoru_core::TsigKeys::new()
}

/// A revision with one warning of each kind logs them in this order, each whole with its file: the
/// key that the set does not hold, the transfers, the catalog zones, then the NOTIFY. Breaks: put
/// the catalog zones after the NOTIFY, log another field than `path`, log the code beside the
/// words, write the path in another form, or log from another module.
#[test]
fn each_kind_of_warning_logs_its_line_in_the_order_of_the_kinds() {
    let mut files = vec![catalog(
        "catalog",
        "catalog.invalid",
        "[transfer]\nallow = []\n",
    )];
    files.extend(primary(
        "keyed",
        "keyed.example",
        "[[transfer.allow]]\nkey = [\"gone.example\"]\n",
        "",
    ));
    files.extend(primary("open", "open.example", OPEN, ""));
    files.extend(primary("plain", "plain.example", "", ""));
    let snapshot = snapshot(set_ok(&files), &["catalog"], SERVER);
    let keys = no_keys();
    let logged = lines(|| crate::transfer::log_revision_warnings(None, &snapshot, Some(&keys)));
    assert_eq!(
        logged,
        [
            "WARN config::transfer: zone keyed names a TSIG key at transfer.allow[0].key[0] that \
             this server does not hold, so the rule allows nobody by it. This warning repeats no \
             part of the name path=zones/keyed/zone.toml",
            "WARN config::transfer: zone open can be transferred by every address of IPv4 \
             path=zones/open/zone.toml",
            "WARN config::transfer: catalog catalog has no transfer rule, so no consumer can read \
             it path=zones/catalog/zone.toml",
            "WARN config::transfer: zone catalog notifies 192.0.2.53:53, and its transfer rules or \
             its query_from refuse it path=server.toml",
            "WARN config::transfer: zone plain notifies 192.0.2.53:53, and its transfer rules or \
             its query_from refuse it path=server.toml",
        ]
    );
}

/// 63 warnings of transfers and 3 of NOTIFY log the 63, then 1 of NOTIFY in the room that is left,
/// then the line that counts the other 2, whole. Breaks: cap each kind apart, which logs the 3,
/// take 65, or count the rest without the NOTIFY warnings.
#[test]
fn the_cap_leaves_the_notify_warnings_the_room_that_the_transfers_leave() {
    let mut files = Vec::new();
    for at in 0..63 {
        files.extend(primary(
            &format!("o{at:02}"),
            &format!("o{at:02}.example"),
            OPEN,
            "",
        ));
    }
    for at in 0..3 {
        files.extend(primary(
            &format!("p{at}"),
            &format!("p{at}.example"),
            "",
            "",
        ));
    }
    let snapshot = snapshot(set_ok(&files), &[], SERVER);
    let logged = lines(|| crate::transfer::log_warnings(&snapshot));
    assert_eq!(logged.len(), 65, "{logged:#?}");
    assert!(
        logged[..63]
            .iter()
            .all(|line| line.contains("can be transferred by every address of IPv4")),
        "{logged:#?}"
    );
    assert_eq!(
        logged[63..],
        [
            "WARN config::transfer: zone p0 notifies 192.0.2.53:53, and its transfer rules or its \
             query_from refuse it path=server.toml",
            "WARN config::transfer: 2 more warnings about zone transfers, catalog zones, NOTIFY and forwarded updates \
             are not logged one by one. Fix the ones above first path=\"server.toml\"",
        ]
    );
}

/// A node with exposures logs nothing more in the log of the warnings of its revision: 70
/// warnings of transfers log 64 and the line that counts 6, and no line names the setting of the
/// exposure. The exposures have a log of their own, with no cap. Break: send the exposures through
/// the warnings of the revision, which counts 7 or more.
#[test]
fn the_cap_does_not_count_the_exposures_of_the_node() {
    let mut files = Vec::new();
    for at in 0..70 {
        files.extend(primary(
            &format!("o{at:02}"),
            &format!("o{at:02}.example"),
            OPEN,
            "",
        ));
    }
    let mut snapshot = snapshot(set_ok(&files), &[], "");
    let raw: raw::Node = toml::from_str("listen = [\"1.2.3.4:53\"]\n").expect("a node.toml");
    snapshot.node = crate::Node::validate(raw, Path::new("node.toml")).expect("a node.toml");
    assert!(
        !tadoru_core::exposure::exposures(
            snapshot.node.listen(),
            snapshot.node.recursion(),
            snapshot.node.rate_bypass()
        )
        .is_empty(),
        "the premise: the node exposes"
    );
    let logged = lines(|| crate::transfer::log_warnings(&snapshot));
    assert_eq!(logged.len(), 65, "{logged:#?}");
    assert!(
        logged[64].contains(
            "6 more warnings about zone transfers, catalog zones, NOTIFY and forwarded updates are not logged one \
             by one"
        ),
        "{logged:#?}"
    );
    assert!(
        logged.iter().all(|line| !line.contains("allow_recursion")),
        "{logged:#?}"
    );
}

/// The list that the log reads gives each warning of the revision of the first test with its
/// file, its code and the words of its line, in the order of the log, and the cut list counts
/// them. Breaks: give an entry the file of another, the code of another case, or other words than
/// the line of the log.
#[test]
fn the_list_of_the_warnings_is_the_log_in_its_order() {
    use crate::revision_warnings::{CappedWarnings, WarningCode, revision_warnings};

    let mut files = vec![catalog(
        "catalog",
        "catalog.invalid",
        "[transfer]\nallow = []\n",
    )];
    files.extend(primary(
        "keyed",
        "keyed.example",
        "[[transfer.allow]]\nkey = [\"gone.example\"]\n",
        "",
    ));
    files.extend(primary("open", "open.example", OPEN, ""));
    files.extend(primary("plain", "plain.example", "", ""));
    let snapshot = snapshot(set_ok(&files), &["catalog"], SERVER);
    let keys = no_keys();
    let list = revision_warnings(None, &snapshot, Some(&keys));
    let said: Vec<(String, WarningCode)> = list
        .iter()
        .map(|warning| (warning.file.display().to_string(), warning.code))
        .collect();
    assert_eq!(
        said,
        [
            (
                String::from("zones/keyed/zone.toml"),
                WarningCode::TransferUnheldKey
            ),
            (
                String::from("zones/open/zone.toml"),
                WarningCode::TransferWholeFamily
            ),
            (
                String::from("zones/catalog/zone.toml"),
                WarningCode::CatalogUnread
            ),
            (String::from("server.toml"), WarningCode::NotifyRefused),
            (String::from("server.toml"), WarningCode::NotifyRefused),
        ]
    );
    let logged = lines(|| crate::transfer::log_revision_warnings(None, &snapshot, Some(&keys)));
    assert_eq!(logged.len(), list.len(), "{logged:#?}");
    for (warning, line) in list.iter().zip(&logged) {
        assert_eq!(
            *line,
            format!(
                "WARN config::transfer: {} path={}",
                warning.detail,
                warning.file.display()
            )
        );
    }
    // With no key set, the key warning goes and the rest stay in their order.
    let unkeyed = revision_warnings(None, &snapshot, None);
    assert_eq!(unkeyed[..], list[1..]);
    let cut = CappedWarnings::of(list);
    assert_eq!((cut.shown().len(), cut.total(), cut.rest()), (5, 5, 0));
}
