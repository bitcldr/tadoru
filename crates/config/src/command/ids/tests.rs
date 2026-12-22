use std::path::PathBuf;

use super::{SUMMARY_SHOWN, summarize};
use crate::Payload;

const S: &str = "tadoru-sentinel-t9";
const ZONE: &str = "zones/corp/zone.toml";

fn set(setting: &str, value: &str) -> Payload {
    Payload::Set {
        path: PathBuf::from(ZONE),
        setting: setting.to_owned(),
        value: value.to_owned(),
    }
}

/// The summary of a change leaves out a value of a setting of transfers over TLS, by its setting
/// in any spelling and by a key inside the value, also where the value has a wrong shape or the
/// setting does not read. The setting shows up to such a key, and a setting that does not read and
/// names such a key or holds a `\` shows as fixed words. A table of a catalog keeps the words of the keys that it takes out. A
/// batch past its cut names no value either. Controls: `default_ttl` and a `member` with no such
/// key keep their values. Break: no walk of the value (the `member` cases fail), the setting
/// matched as text (`'transfer'.allow` fails), or the value left out after `taken_out_summary`
/// alone (the cases with `taken_out` fail), or the setting shown whole (the cases of a key inside
/// `transfer` and of a setting that does not read fail).
#[test]
fn summarize_leaves_out_a_value_of_xot() {
    let rule = format!("{{ client_certificate = [\"{S}\"] }}");
    let cases = [
        (
            set("primary_pins", &format!("[\"{S}\"]")),
            "set primary_pins in ",
        ),
        (
            set("transfer.allow", &format!("[{rule}]")),
            "set transfer.allow in ",
        ),
        (
            set("transfer.allow", &format!("\"{S}\"")),
            "set transfer.allow in ",
        ),
        (
            set("transfer.allow", &format!("[\"{S}\"]")),
            "set transfer.allow in ",
        ),
        (
            set("'transfer'.allow", &format!("[{{ from = [\"{S}\"] }}]")),
            "set transfer.allow in ",
        ),
        (
            set(&format!("member.transfer.{S}"), "1"),
            "set member.transfer in ",
        ),
        (
            set(&format!("'zones'.\"transfer\".allow.{S}"), "[]"),
            "set zones.transfer.allow in ",
        ),
        (
            set(&format!("primary_pins = [\"{S}\"]"), "1"),
            "set a setting that does not read in ",
        ),
        (
            set(&format!("tr\\u0061nsfer {S}"), "1"),
            "set a setting that does not read in ",
        ),
        (
            set("member", &format!("{{ primary_pins = [\"{S}\"] }}")),
            "set member in ",
        ),
        (
            set(
                "member",
                &format!("{{ taken_out = [\"primary_key\"], transfer = {{ allow = [{rule}] }} }}"),
            ),
            "take out member.primary_key in zones/corp/zone.toml, and set member in ",
        ),
        (
            set(
                "group",
                &format!(
                    "[{{ name = \"a\", taken_out = [\"notify_key\"], transfer = {{ allow = \
                     [{rule}] }} }}]"
                ),
            ),
            "take out group[0].notify_key in zones/corp/zone.toml, and set group in ",
        ),
        (set("a b", &format!("\"{S}\"")), "set a b in "),
    ];
    for (payload, start) in &cases {
        let summary = summarize(payload);
        assert!(summary.starts_with(start), "{summary}");
        assert!(
            summary.ends_with("zones/corp/zone.toml, with its value left out"),
            "{summary}"
        );
        assert!(!summary.contains(S), "{summary}");
    }
    let mut members: Vec<Payload> = cases.iter().map(|(payload, _)| payload.clone()).collect();
    members.extend(cases.iter().map(|(payload, _)| payload.clone()));
    assert!(members.len() > SUMMARY_SHOWN);
    let batch = summarize(&Payload::Batch(members));
    assert!(batch.contains(" more"), "{batch}");
    assert!(!batch.contains(S), "{batch}");
    // A key inside such a setting, taken out, is shown by the setting alone.
    let unset = summarize(&Payload::Unset {
        path: PathBuf::from(ZONE),
        setting: format!("member.transfer.{S}"),
    });
    assert_eq!(
        unset,
        "put member.transfer back to its default in zones/corp/zone.toml"
    );
    // The scope: a value of another setting stays in the summary.
    assert_eq!(
        summarize(&set("default_ttl", "3600")),
        "set default_ttl to 3600 in zones/corp/zone.toml"
    );
    let plain = summarize(&set("member", &format!("{{ primaries = [\"{S}\"] }}")));
    assert!(plain.contains(S), "{plain}");
}
