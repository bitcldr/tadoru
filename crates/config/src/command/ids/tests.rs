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

/// The summary of a change leaves out a value that does not decode as its setting, in each file
/// whose settings this build reads, as the refusal of the change leaves it out: a number, a list,
/// a flag, a table and a setting that the file does not know, alone and in a batch, and a table of
/// a catalog that takes keys out keeps the words of those keys. Controls: a value of the type of
/// its setting stays. Break: no check of the decode in `summarize` (every case fails), or the check
/// after `taken_out_summary` (the case of `member` fails).
#[test]
fn summarize_leaves_out_a_value_that_does_not_decode() {
    let quoted = format!("\"{S}\"");
    let at = |path: &str, setting: &str, value: &str| Payload::Set {
        path: PathBuf::from(path),
        setting: setting.to_owned(),
        value: value.to_owned(),
    };
    let cases = [
        (
            at(ZONE, "default_ttl", &quoted),
            "set default_ttl in zones/corp/zone.toml",
        ),
        (
            at("server.toml", "max_retries", &format!("[{quoted}]")),
            "set max_retries in server.toml",
        ),
        (
            at("server.toml", "zones.default_ttl", &quoted),
            "set zones.default_ttl in server.toml",
        ),
        (
            at("server.toml", "zones", &quoted),
            "set zones in server.toml",
        ),
        (
            at("server.toml", "nosuch", &quoted),
            "set nosuch in server.toml",
        ),
        (
            at("node.toml", "listen", &quoted),
            "set listen in node.toml",
        ),
        (
            at("blocking.toml", "enabled", &quoted),
            "set enabled in blocking.toml",
        ),
        (
            at("clients.toml", "client", &quoted),
            "set client in clients.toml",
        ),
        (
            at(
                ZONE,
                "member",
                &format!("{{ taken_out = [\"notify_key\"], min_refresh = {quoted} }}"),
            ),
            "take out member.notify_key in zones/corp/zone.toml, and set member in \
             zones/corp/zone.toml",
        ),
    ];
    for (payload, said) in &cases {
        assert_eq!(
            summarize(payload),
            format!("{said}, with its value left out")
        );
    }
    let batch = summarize(&Payload::Batch(
        cases.iter().map(|(payload, _)| payload.clone()).collect(),
    ));
    assert!(!batch.contains(S), "{batch}");
    for (payload, said) in [
        (
            at("server.toml", "max_retries", "4"),
            "set max_retries to 4 in server.toml",
        ),
        (
            at("node.toml", "listen", &format!("[{quoted}]")),
            &*format!("set listen to [{quoted}] in node.toml"),
        ),
        (
            at("blocking.toml", "enabled", "false"),
            "set enabled to false in blocking.toml",
        ),
        (
            at(
                ZONE,
                "member",
                "{ taken_out = [\"notify_key\"], min_refresh = 900 }",
            ),
            "take out member.notify_key in zones/corp/zone.toml, and set member to { min_refresh \
             = 900 }",
        ),
    ] {
        assert_eq!(summarize(&payload), said);
    }
}

/// The summary of a change of `sign-in.toml` holds no value and no text that a request made up, in a
/// batch too, and under each spelling that a volume takes for the file. A change of another file keeps its
/// value. Breaks: the exact name; a value left out for one setting alone; the setting as it was sent.
#[test]
fn a_summary_of_the_sign_in_file_holds_no_value() {
    let path = |name: &str| PathBuf::from(name);
    let set = |name: &str, setting: &str| Payload::Set {
        path: path(name),
        setting: setting.to_owned(),
        value: format!("\"{S}\""),
    };
    let unset = |setting: &str| Payload::Unset {
        path: path("sign-in.toml"),
        setting: setting.to_owned(),
    };
    let cases = [
        (
            set("sign-in.toml", "oidc.client_id"),
            "set oidc.client_id in sign-in.toml, with its value left out",
        ),
        (
            set("Sign-In.toml", "outside_login_days"),
            "set outside_login_days in Sign-In.toml, with its value left out",
        ),
        (
            set("sign-in.toml", S),
            "set a setting that is not known in sign-in.toml, with its value left out",
        ),
        (
            unset("oidc.issuer"),
            "put oidc.issuer back to its default in sign-in.toml",
        ),
        (
            unset(&format!("oidc.{S}")),
            "put a setting that is not known back to its default in sign-in.toml",
        ),
        (
            Payload::ReplaceFile {
                path: path("sign-in.toml"),
                content: S.to_owned(),
            },
            "replace sign-in.toml",
        ),
    ];
    for (payload, said) in &cases {
        assert_eq!(summarize(payload), *said);
    }
    let batch = summarize(&Payload::Batch(
        cases.iter().map(|(payload, _)| payload.clone()).collect(),
    ));
    assert!(!batch.contains(S), "{batch}");
    assert!(summarize(&set("node.toml", "name")).contains(S));
}

/// The summary of a change of `console_url` holds no value: in each spelling of the key, in another file
/// name, in a batch, and where another setting brings the key along. Break: compare the text of the key.
#[test]
fn a_summary_of_the_console_url_holds_no_value() {
    let set = |path: &str, setting: &str, value: &str| Payload::Set {
        path: PathBuf::from(path),
        setting: setting.to_owned(),
        value: value.to_owned(),
    };
    let url = format!("\"https://dns.example.com/?key={S}\"");
    let said = "set console_url in node.toml, with its value left out";
    let cases = [
        set("node.toml", "console_url", &url),
        set("node.toml", "\"console_url\"", &url),
        set("node.toml", "\"console\\u005furl\"", &url),
        set("node.toml", &format!("console_url.{S}"), "1"),
        set("node.toml", "name", &format!("\"a\"\nconsole_url = {url}")),
    ];
    for payload in &cases {
        assert_eq!(summarize(payload), said);
    }
    let batch = summarize(&Payload::Batch(cases.to_vec()));
    assert!(!batch.contains(S), "{batch}");
    assert!(!summarize(&set("Node.toml", "console_url", &url)).contains(S));
    let unset = |setting: &str| {
        summarize(&Payload::Unset {
            path: PathBuf::from("node.toml"),
            setting: setting.to_owned(),
        })
    };
    let back = "put console_url back to its default in node.toml";
    assert_eq!(unset(&format!("console_url.{S}")), back);
}

/// The summary of a value that does not read keeps the name of the setting that was sent, and names no other
/// one. Break: take a `\` in the value for the key `console_url`.
#[test]
fn a_summary_names_no_setting_that_was_not_sent() {
    let set = |setting: &str, value: String| {
        summarize(&Payload::Set {
            path: PathBuf::from("node.toml"),
            setting: setting.to_owned(),
            value,
        })
    };
    let said = "set name in node.toml, with its value left out";
    assert_eq!(set("name", format!("\"{S}\\q\"")), said);
    assert_eq!(set("name", format!("\"a\"\nconsole_url = {S}")), said);
    let unread = set(&format!("console_url = {S}"), String::from("1"));
    assert!(
        !unread.contains(S) && !unread.contains("console_url"),
        "{unread}"
    );
}
