//! The values before and after of a revision, the difference of a rollback and the rows of the
//! revisions show no value of transfers over TLS that does not decode, no TSIG key name of a rule
//! of transfers, and no key inside such a setting that no file holds.

use super::*;

const S: &str = "tadoru-sentinel-t51";

/// A rule of transfers whose TSIG key `S` this server does not hold commits with a warning, and a
/// later revision takes it out. The changes of both revisions, the difference of a rollback to the
/// first, and the rows of the revisions show the key as the fixed words of a history, and the
/// network of the rule as it is. A refused change with a key inside `transfer` that no file holds
/// names `zones.transfer` in its row, also where its name is past the depth that the parser of a
/// key path reads. Controls: the same key name in a setting outside transfers
/// shows, and so does the network. Break: the comparison with no rule of a history.
#[tokio::test]
async fn a_history_shows_no_key_name_of_a_rule_of_transfers() {
    let (_dir, _state, router, manager) = served();
    let rule = format!("[[zones.transfer.allow]]\nfrom = [\"192.0.2.0/24\"]\nkey = [\"{S}\"]\n");
    assert_eq!(submit(&manager, "keyed", replace("server.toml", &rule)), 2);
    let plain = format!("max_retries = 3\nrebind_allow = [\"{S}.example\"]\n");
    assert_eq!(submit(&manager, "plain", replace("server.toml", &plain)), 3);
    let refused = manager.submit(
        Command {
            id: CommandId::new("unknown-key").unwrap(),
            origin: tadoru_core::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: replace("server.toml", &format!("[zones.transfer]\n{S}x = 1\n")),
        },
        UnixSeconds::new(9000),
    );
    assert!(refused.is_err(), "{refused:?}");
    // A name past the depth that the parser of a key path reads, from a header and dotted keys.
    let deep = format!(
        "[zones.transfer{}]\n{}{S}y = 1\n",
        ".a".repeat(60),
        "b.".repeat(28)
    );
    let refused = manager.submit(
        Command {
            id: CommandId::new("deep-key").unwrap(),
            origin: tadoru_core::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: replace("server.toml", &deep),
        },
        UnixSeconds::new(9010),
    );
    assert!(refused.is_err(), "{refused:?}");
    let (_, _, rows) = call(&router, get("/api/revisions")).await;
    assert!(!rows.contains(&format!("{S}x")), "{rows}");
    assert!(!rows.contains(&format!("{S}y")), "{rows}");
    assert!(rows.contains("zones.transfer"), "{rows}");
    let hidden = Value::from(settings::xot_input::HIDDEN);
    let keyed = changes_of(&router, 2, "").await;
    let setting = &keyed["files"][0]["settings"][0];
    assert_eq!(setting["setting"], "zones.transfer.allow", "{keyed}");
    assert_eq!(
        setting["after"],
        json!([{"from": ["192.0.2.0/24"], "key": [hidden.clone()]}]),
        "{keyed}"
    );
    let later = changes_of(&router, 3, "").await;
    let difference = difference_of(&router, 2, "").await;
    for text in [keyed.to_string(), later.to_string(), difference.to_string()] {
        assert!(!text.contains(&format!("\"{S}\"")), "{text}");
        assert!(text.contains(hidden.as_str().unwrap()), "{text}");
    }
    // Controls: outside transfers, the name shows.
    assert!(
        later.to_string().contains(&format!("{S}.example")),
        "{later}"
    );
    assert!(rows.contains("rebind_allow"), "{rows}");
}
