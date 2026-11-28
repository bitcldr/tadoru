//! Tests of `tadoru cache`.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::cli::tests::adopted;
use crate::cli::*;

/// The browse prints the SOA of each denial that has one, and no line for a denial that
/// came with none. The rest of the output is the same either way.
#[test]
fn the_cache_lines_print_no_soa_line_for_a_bare_denial() {
    let soa = "example.com. 60 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 \
               604800 60";
    let body = |soa: Option<&str>| {
        let mut entry = serde_json::json!({
            "type": "MX", "kind": "no-records", "ttl": 50, "stale": false,
            "validation": "unchecked",
        });
        let mut denied = serde_json::json!({
            "ttl": 40, "stale": true, "validation": "unchecked",
        });
        if let Some(soa) = soa {
            entry["soa"] = soa.into();
            denied["soa"] = soa.into();
        }
        serde_json::json!({
            "name": "gone.example.com.",
            "entries": [entry],
            "does_not_exist": denied,
            "tailored": [],
            "names_hidden": true,
            "totals": {
                "answers": { "names": 2, "older": 0, "bytes": 900 },
                "tailored": { "answers": 0, "bytes": 0 },
                "delegations": { "cuts": 0, "bytes": 0 },
            },
        })
        .to_string()
    };
    let totals = "  in all: 2 names (0 older) in 900 bytes, 0 tailored answers in 0 bytes, 0 \
                  zone cuts in 0 bytes";
    let hidden = "  names below are hidden, because store_names is off";
    let shown = format!("    {soa}");
    assert_eq!(
        super::cache_lines(&body(Some(soa))).unwrap(),
        [
            "gone.example.com.",
            "  MX     no-records 50s",
            shown.as_str(),
            "  does not exist, 40s stale",
            shown.as_str(),
            hidden,
            totals,
        ]
    );
    assert_eq!(
        super::cache_lines(&body(None)).unwrap(),
        [
            "gone.example.com.",
            "  MX     no-records 50s",
            "  does not exist, 40s stale",
            hidden,
            totals,
        ]
    );
}

/// A query value keeps the unreserved bytes and writes every other one as `%XX`.
#[test]
fn a_query_value_is_percent_encoded() {
    assert_eq!(query_value("www.example-1.com"), "www.example-1.com");
    assert_eq!(query_value("a b&c=d"), "a%20b%26c%3Dd");
    assert_eq!(query_value(r"a\;b"), "a%5C%3Bb");
    assert_eq!(query_value("."), ".");
}

/// With no server answering, `flush --all` deletes the snapshot where it takes the state root's
/// lock, and it is refused where something else holds the lock. Every other form is refused.
#[test]
fn an_offline_flush_needs_the_state_root_to_itself() {
    let (_dir, roots) = adopted();
    let directory = roots.state.path.join("cache");
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("snapshot.bin");
    std::fs::write(&file, b"old").unwrap();
    let all = CacheCommand::Flush {
        name: None,
        below: false,
        all: true,
    };

    let held = Owner::take(&roots.state.path).unwrap();
    let refused = cache_offline(&roots, &all).expect_err("the lock is held");
    assert!(refused.contains("another command holds it"), "{refused}");
    assert!(file.exists(), "a refusal deleted the file");
    drop(held);

    let show = CacheCommand::Show {
        name: None,
        limit: None,
        after: None,
        json: false,
    };
    assert!(cache_offline(&roots, &show).is_err());
    cache_offline(&roots, &all).expect("the lock is free");
    assert!(!file.exists());
}
