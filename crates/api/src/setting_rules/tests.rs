#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use serde_json::json;
use utoipa::OpenApi as _;

fn document() -> Value {
    serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap()
}

/// The node of a property that holds the type of its value, as `fill` finds it.
fn node<'a>(document: &'a Value, component: &str, key: &str) -> &'a Value {
    let property = &document["components"]["schemas"][component]["properties"][key];
    assert!(!property.is_null(), "{component} has no property {key}");
    match property.get("oneOf").and_then(Value::as_array) {
        Some(branches) => branches
            .iter()
            .find(|branch| branch["type"] != "null")
            .expect("a branch that is not null"),
        None => property,
    }
}

/// The test values of the settings forms, written by hand.
#[test]
fn the_schema_says_what_the_rule_says() {
    let document = document();
    let at = |component: &str, key: &str, keyword: &str| {
        node(&document, component, key).get(keyword).cloned()
    };
    assert_eq!(at("Server", "max_retries", "minimum"), Some(json!(0)));
    assert_eq!(at("Server", "max_retries", "maximum"), Some(json!(10)));
    assert_eq!(at("Server", "max_retries", "default"), Some(json!(2)));
    assert_eq!(at("ServerPatch", "max_retries", "maximum"), Some(json!(10)));
    assert_eq!(at("ServerPatch", "max_retries", "default"), None);
    assert_eq!(
        at("BlockingPatch", "refresh_hours", "minimum"),
        at("Blocking", "refresh_hours", "minimum")
    );
    assert!(at("BlockingPatch", "refresh_hours", "minimum").is_some());
    assert_eq!(at("BlockingPatch", "refresh_hours", "default"), None);
    assert!(at("Blocking", "refresh_hours", "default").is_some());
    assert_eq!(
        at("Server", "lame_interval_minutes", "minimum"),
        Some(json!(30))
    );
    assert_eq!(
        at("Server", "lame_interval_minutes", "maximum"),
        Some(json!(1440))
    );
    assert_eq!(
        at("Server", "resolution", "enum"),
        Some(json!(["forward", "recurse", null]))
    );
    assert_eq!(
        at("Server", "resolution", "default"),
        Some(json!("forward"))
    );
    assert_eq!(
        at("ZoneDefaults", "retry", "maximum"),
        Some(json!(2_147_483_647))
    );
    assert_eq!(at("ZoneDefaults", "retry", "default"), Some(json!(900)));
    assert_eq!(at("ServerPatch", "zones.retry", "minimum"), Some(json!(0)));
    assert_eq!(at("Node", "udp_workers", "x-restart"), Some(json!(true)));
    assert_eq!(at("Node", "listen", "minItems"), Some(json!(1)));
    // The six DNS listen lists keep the device of a served address until a restart, read
    // through the rule of each in `Node::RULES` and in the schema of both components.
    for list in tadoru_core::ListenList::ALL {
        let setting = list.setting();
        let rule = settings::Node::RULES
            .iter()
            .find(|rule| rule.setting == setting)
            .unwrap();
        assert_eq!(rule.applies, Applies::SometimesAfterRestart, "{setting}");
        assert_eq!(
            at("Node", setting, "x-restart"),
            Some(json!(true)),
            "{setting}"
        );
        assert_eq!(
            at("NodePatch", setting, "x-restart"),
            Some(json!(true)),
            "{setting}"
        );
    }
    assert_eq!(
        at("Node", "name", "pattern"),
        Some(json!("^[A-Za-z0-9_.-]+$"))
    );
    assert_eq!(at("Node", "name", "minLength"), Some(json!(1)));
    assert_eq!(at("Node", "name", "maxLength"), Some(json!(63)));
    assert_eq!(at("Node", "name", "default"), None);
    assert_eq!(at("Server", "forward", "maxItems"), Some(json!(32)));
    // One network of each family, in the read and the body.
    assert_eq!(at("Server", "ecs_network", "maxItems"), Some(json!(2)));
    assert_eq!(at("ServerPatch", "ecs_network", "maxItems"), Some(json!(2)));
    assert_eq!(at("Server", "ecs_network", "default"), Some(json!([])));
    assert_eq!(at("ServerPatch", "ecs_network", "default"), None);
    assert_eq!(at("Forward", "note", "x-max-bytes"), Some(json!(255)));
    assert_eq!(at("Forward", "dnssec", "default"), Some(json!("validate")));
    assert_eq!(at("Server", "root_hints", "default"), None);
    assert_eq!(
        at("Server", "delegation_bytes", "minimum"),
        Some(json!(524_288))
    );
    // `Server.zones` is the component, so a read of `[zones]` gets its rules through it.
    assert_eq!(
        node(&document, "Server", "zones")["$ref"],
        "#/components/schemas/ZoneDefaults"
    );
    assert_eq!(
        document["paths"]["/api/node"]["patch"]["requestBody"]["content"]["application/json"]["schema"]
            ["$ref"],
        "#/components/schemas/NodePatch"
    );
}

/// The two settings of the log file keep their bounds and their default in the schema that the
/// console reads, a body keeps the bounds alone, and neither waits for a restart. Break: a rule
/// of the settings that names no bound.
#[test]
fn the_schema_of_the_log_file_settings() {
    let document = document();
    let at = |component: &str, key: &str, keyword: &str| {
        node(&document, component, key).get(keyword).cloned()
    };
    for (key, least, most, default) in [
        ("log_file_days", 0, 365, 0),
        ("log_file_mib", 16, 65_536, 256),
    ] {
        assert_eq!(at("Node", key, "minimum"), Some(json!(least)), "{key}");
        assert_eq!(at("Node", key, "maximum"), Some(json!(most)), "{key}");
        assert_eq!(at("Node", key, "default"), Some(json!(default)), "{key}");
        assert_eq!(at("Node", key, "x-restart"), None, "{key}");
        assert_eq!(at("NodePatch", key, "maximum"), Some(json!(most)), "{key}");
        assert_eq!(at("NodePatch", key, "default"), None, "{key}");
    }
}

/// `telemetry_storage` is `disk` or `memory`, `disk` by default, and `telemetry_memory_mib` is
/// 16 to 4096, 256 by default, in the read, which can give the room of a stored file. A body keeps
/// the words and the bounds alone, and takes the room of a change, 128 to 4096. Both wait for a
/// restart. Breaks: a default of `"memory"`, or a room that applies at once; the body with the
/// least of the file.
#[test]
fn the_schema_of_the_place_of_the_query_log() {
    let document = document();
    let at = |component: &str, key: &str, keyword: &str| {
        node(&document, component, key).get(keyword).cloned()
    };
    for component in ["Node", "NodePatch"] {
        assert_eq!(
            at(component, "telemetry_storage", "enum"),
            Some(json!(["disk", "memory", null])),
            "{component}"
        );
        let least = match component {
            "Node" => 16,
            _ => 128,
        };
        assert_eq!(
            at(component, "telemetry_memory_mib", "minimum"),
            Some(json!(least)),
            "{component}"
        );
        assert_eq!(
            at(component, "telemetry_memory_mib", "maximum"),
            Some(json!(4096)),
            "{component}"
        );
        for key in ["telemetry_storage", "telemetry_memory_mib"] {
            assert_eq!(at(component, key, "x-restart"), Some(json!(true)), "{key}");
        }
    }
    assert_eq!(
        at("Node", "telemetry_storage", "default"),
        Some(json!("disk"))
    );
    assert_eq!(
        at("Node", "telemetry_memory_mib", "default"),
        Some(json!(256))
    );
    assert_eq!(at("NodePatch", "telemetry_storage", "default"), None);
    assert_eq!(at("NodePatch", "telemetry_memory_mib", "default"), None);
}

/// `update_check` and `update_prereleases` are booleans, off by default in the schema that the
/// console reads, and neither waits for a restart. Break: a default of `true`,
/// or an `x-restart`.
#[test]
fn the_schema_of_the_update_check() {
    let document = document();
    for setting in ["update_check", "update_prereleases"] {
        let at = |component: &str, keyword: &str| {
            node(&document, component, setting).get(keyword).cloned()
        };
        assert_eq!(at("Node", "default"), Some(json!(false)), "{setting}");
        assert_eq!(at("Node", "x-restart"), None, "{setting}");
        assert_eq!(at("NodePatch", "default"), None, "{setting}");
        assert_eq!(
            at("NodePatch", "type"),
            Some(json!(["boolean", "null"])),
            "{setting}"
        );
    }
}

/// `log_local_time` is off by default in the schema that the console reads, and it does not wait
/// for a restart. Break: a default of `true`, or an `x-restart`.
#[test]
fn the_schema_of_the_local_time_setting() {
    let document = document();
    let at = |component: &str, keyword: &str| {
        node(&document, component, "log_local_time")
            .get(keyword)
            .cloned()
    };
    assert_eq!(at("Node", "default"), Some(json!(false)));
    assert_eq!(at("Node", "x-restart"), None);
    assert_eq!(at("NodePatch", "default"), None);
    assert_eq!(at("NodePatch", "type"), Some(json!(["boolean", "null"])));
}

/// `tls_self_signed` is a boolean of `GET` and `PATCH /api/node`, `false` by default in the
/// read and with no default in a body, and it waits for no restart. Break: a
/// default of `true` in the rules of `config`, or the setting left out of the schema.
#[test]
fn the_schema_of_the_self_signed_setting() {
    let document = document();
    let at = |component: &str, keyword: &str| {
        node(&document, component, "tls_self_signed")
            .get(keyword)
            .cloned()
    };
    assert_eq!(at("Node", "type"), Some(json!(["boolean", "null"])));
    assert_eq!(at("Node", "default"), Some(json!(false)));
    assert_eq!(at("Node", "x-restart"), None);
    assert_eq!(at("NodePatch", "type"), Some(json!(["boolean", "null"])));
    assert_eq!(at("NodePatch", "default"), None);
}

/// `http_help_page` is a boolean of `GET` and `PATCH /api/node`, `true` by default in the read
/// and with no default in a body, and it waits for no restart. Break: a default of `false` in
/// the rules of `config`.
#[test]
fn the_schema_of_the_help_page_setting() {
    let document = document();
    let at = |component: &str, keyword: &str| {
        node(&document, component, "http_help_page")
            .get(keyword)
            .cloned()
    };
    assert_eq!(at("Node", "type"), Some(json!(["boolean", "null"])));
    assert_eq!(at("Node", "default"), Some(json!(true)));
    assert_eq!(at("Node", "x-restart"), None);
    assert_eq!(at("NodePatch", "type"), Some(json!(["boolean", "null"])));
    assert_eq!(at("NodePatch", "default"), None);
}

/// `keep_days` of `[audit]` has its bounds in the read and in the body of `PATCH /api/server`, and
/// its default in the read alone.
/// Break: leave out the row of `Audit`, or the rules of `[audit]` in the row of `ServerPatch`.
#[test]
fn the_schema_of_the_days_of_the_audit() {
    let document = document();
    let at = |component: &str, key: &str, keyword: &str| {
        node(&document, component, key).get(keyword).cloned()
    };
    for (component, key) in [("Audit", "keep_days"), ("ServerPatch", "audit.keep_days")] {
        assert_eq!(
            at(component, key, "minimum"),
            Some(json!(30)),
            "{component}"
        );
        assert_eq!(
            at(component, key, "maximum"),
            Some(json!(3650)),
            "{component}"
        );
    }
    assert_eq!(at("Audit", "keep_days", "default"), Some(json!(365)));
    assert_eq!(at("ServerPatch", "audit.keep_days", "default"), None);
}

/// `recursion_private_on_global` is a boolean of `GET` and `PATCH /api/node`, `false` by default in
/// the read and with no default in a body, and it waits for no restart: a revision applies it.
/// Break: a default of `true` in the rules of `config`, or no field in the raw type.
#[test]
fn the_schema_of_the_setting_of_a_private_source_at_a_global_address() {
    let document = document();
    let at = |component: &str, keyword: &str| {
        node(&document, component, "recursion_private_on_global")
            .get(keyword)
            .cloned()
    };
    assert_eq!(at("Node", "type"), Some(json!(["boolean", "null"])));
    assert_eq!(at("Node", "default"), Some(json!(false)));
    assert_eq!(at("Node", "x-restart"), None);
    assert_eq!(at("NodePatch", "type"), Some(json!(["boolean", "null"])));
    assert_eq!(at("NodePatch", "default"), None);
}

/// `console_http3` is a boolean of `GET` and `PATCH /api/node`, `false` by default in the read
/// and with no default in a body, and it waits for no restart. Break: a default
/// of `true` in the rules of `config`, or no field in the raw type.
#[test]
fn the_schema_of_the_setting_of_http3_for_the_console() {
    let document = document();
    let at = |component: &str, keyword: &str| {
        node(&document, component, "console_http3")
            .get(keyword)
            .cloned()
    };
    assert_eq!(at("Node", "type"), Some(json!(["boolean", "null"])));
    assert_eq!(at("Node", "default"), Some(json!(false)));
    assert_eq!(at("Node", "x-restart"), None);
    assert_eq!(at("NodePatch", "type"), Some(json!(["boolean", "null"])));
    assert_eq!(at("NodePatch", "default"), None);
}

/// `log_resolution_errors` is on by default in the schema that the console reads, and it does
/// not wait for a restart. Break: a default of `false`, or an `x-restart`.
#[test]
fn the_schema_of_the_resolution_errors_setting() {
    let document = document();
    let at = |component: &str, keyword: &str| {
        node(&document, component, "log_resolution_errors")
            .get(keyword)
            .cloned()
    };
    assert_eq!(at("Node", "default"), Some(json!(true)));
    assert_eq!(at("Node", "x-restart"), None);
    assert_eq!(at("NodePatch", "default"), None);
    assert_eq!(at("NodePatch", "type"), Some(json!(["boolean", "null"])));
}

/// `rate_window_minutes` of `GET` and `PATCH /api/server` holds 1 to 60, 1 by default in the
/// read and no default in a body, and waits for no restart. Break: a range of
/// 0 to 60 in the rule of `config`.
#[test]
fn the_schema_of_the_rate_window() {
    let document = document();
    let at = |component: &str, keyword: &str| {
        node(&document, component, "rate_window_minutes")
            .get(keyword)
            .cloned()
    };
    assert_eq!(at("Server", "minimum"), Some(json!(1)));
    assert_eq!(at("Server", "maximum"), Some(json!(60)));
    assert_eq!(at("Server", "default"), Some(json!(1)));
    assert_eq!(at("Server", "x-restart"), None);
    assert_eq!(at("ServerPatch", "minimum"), Some(json!(1)));
    assert_eq!(at("ServerPatch", "maximum"), Some(json!(60)));
    assert_eq!(at("ServerPatch", "default"), None);
}

/// `rate_stranger_answers_per_minute` and `rate_stranger_answers_per_second` of `GET` and `PATCH
/// /api/server` hold 0 to 1000000, with the defaults 60 and 500 in the read and none in a body. They
/// wait for no restart, and each description says that zero turns it off and names plain UDP.
/// Breaks: a range of 1 at the bottom in the rule of `config`; a default of 1000 in the template.
#[test]
fn the_schema_of_the_limits_of_strangers() {
    let document = document();
    for (setting, default) in [
        ("rate_stranger_answers_per_minute", 60),
        ("rate_stranger_answers_per_second", 500),
    ] {
        let at = |component: &str, keyword: &str| {
            node(&document, component, setting).get(keyword).cloned()
        };
        for component in ["Server", "ServerPatch"] {
            assert_eq!(
                at(component, "minimum"),
                Some(json!(0)),
                "{setting} {component}"
            );
            assert_eq!(
                at(component, "maximum"),
                Some(json!(1_000_000)),
                "{setting} {component}"
            );
            assert_eq!(at(component, "x-restart"), None, "{setting} {component}");
        }
        assert_eq!(at("Server", "default"), Some(json!(default)), "{setting}");
        assert_eq!(at("ServerPatch", "default"), None, "{setting}");
        let description = at("Server", "description");
        let description = description
            .as_ref()
            .and_then(|text| text.as_str())
            .unwrap_or_default();
        for named in ["plain UDP", "Zero turns", "allow_recursion", "TC bit"] {
            assert!(
                description.contains(named),
                "{setting}: {named} in {description}"
            );
        }
    }
}

/// `rate_udp_queries_per_minute` of `GET` and `PATCH /api/server` holds 0 to 1000000, with no
/// default in the read or in a body, because without it UDP takes `rate_queries_per_minute`. It
/// waits for no restart, and its description says which transports each bar holds. Breaks: a
/// range of 1 to 1000000 in the rule of `config`; a commented line with a default in the
/// default `server.toml`.
#[test]
fn the_schema_of_the_bar_of_udp() {
    let document = document();
    let at = |component: &str, keyword: &str| {
        node(&document, component, "rate_udp_queries_per_minute")
            .get(keyword)
            .cloned()
    };
    for component in ["Server", "ServerPatch"] {
        assert_eq!(at(component, "minimum"), Some(json!(0)), "{component}");
        assert_eq!(
            at(component, "maximum"),
            Some(json!(1_000_000)),
            "{component}"
        );
        assert_eq!(at(component, "default"), None, "{component}");
        assert_eq!(at(component, "x-restart"), None, "{component}");
    }
    let description = at("Server", "description");
    let description = description
        .as_ref()
        .and_then(|text| text.as_str())
        .unwrap_or_default();
    for named in ["plain UDP", "TCP, DoT, DoH, DoQ or DoH over HTTP/3"] {
        assert!(description.contains(named), "{named} in {description}");
    }
}

/// `denial_without_soa_ttl` is 0 to 300 seconds of `GET` and `PATCH /api/server`, 0 by default
/// in the read and with no default in a body, and it waits for no restart.
/// Breaks: a range of (0, 3600), or a default of 30, in the rules of `config`.
#[test]
fn the_schema_of_the_bare_denial_setting() {
    let document = document();
    let at = |component: &str, keyword: &str| {
        node(&document, component, "denial_without_soa_ttl")
            .get(keyword)
            .cloned()
    };
    assert_eq!(at("Server", "minimum"), Some(json!(0)));
    assert_eq!(at("Server", "maximum"), Some(json!(300)));
    assert_eq!(at("Server", "default"), Some(json!(0)));
    assert_eq!(at("Server", "x-restart"), None);
    assert_eq!(at("ServerPatch", "minimum"), Some(json!(0)));
    assert_eq!(at("ServerPatch", "maximum"), Some(json!(300)));
    assert_eq!(at("ServerPatch", "default"), None);
}

/// `rate_prefix` of `GET` and `PATCH /api/server` is a string of the form of two lengths, with
/// the example 24/56 in its description, "24/56" by default in the read and no default in a
/// body, and waits for no restart. Break: no pattern in the
/// rule of `config`.
#[test]
fn the_schema_of_the_rate_prefix() {
    let document = document();
    let at = |component: &str, keyword: &str| {
        node(&document, component, "rate_prefix")
            .get(keyword)
            .cloned()
    };
    let pattern = Some(json!("^[0-9]{1,3}/[0-9]{1,3}$"));
    assert_eq!(at("Server", "pattern"), pattern);
    assert_eq!(at("Server", "default"), Some(json!("24/56")));
    assert_eq!(at("Server", "x-restart"), None);
    assert!(
        at("Server", "description")
            .and_then(|text| text.as_str().map(|text| text.contains("\"24/56\"")))
            .unwrap_or(false),
        "the description gives the example"
    );
    assert_eq!(at("ServerPatch", "pattern"), pattern);
    assert_eq!(at("ServerPatch", "default"), None);
}

/// The values of `blocking.toml` in the schema, written by hand from the checks of
/// `blocking.rs`, and the read of `GET /api/blocking` that refers to them.
#[test]
fn the_schema_of_blocking_says_what_its_checks_say() {
    let document = document();
    let at = |component: &str, key: &str, keyword: &str| {
        node(&document, component, key).get(keyword).cloned()
    };
    assert_eq!(at("Blocking", "refresh_hours", "minimum"), Some(json!(1)));
    assert_eq!(
        at("Blocking", "refresh_hours", "maximum"),
        Some(json!(8760))
    );
    assert_eq!(at("Blocking", "refresh_hours", "default"), Some(json!(24)));
    assert_eq!(
        at("Blocking", "min_refresh_minutes", "minimum"),
        Some(json!(1))
    );
    assert_eq!(
        at("Blocking", "min_refresh_minutes", "default"),
        Some(json!(60))
    );
    assert_eq!(
        at("Blocking", "mode", "enum"),
        Some(json!(["zero", "nodata", "nxdomain", "address", null]))
    );
    assert_eq!(at("Blocking", "mode", "default"), Some(json!("zero")));
    assert_eq!(
        at("Blocking", "private_relay", "enum"),
        Some(json!(["allow", "block", null]))
    );
    assert_eq!(
        at("Blocking", "private_relay", "default"),
        Some(json!("allow"))
    );
    assert_eq!(
        at("Blocking", "answer_ttl_seconds", "maximum"),
        Some(json!(86_400))
    );
    assert_eq!(
        at("Blocking", "answer_ttl_seconds", "default"),
        Some(json!(2))
    );
    assert_eq!(at("Blocking", "canary", "default"), Some(json!(true)));
    assert_eq!(at("Blocking", "bypass", "maxItems"), Some(json!(64)));
    assert_eq!(at("Blocking", "source", "maxItems"), Some(json!(64)));
    assert_eq!(at("Blocking", "source", "default"), Some(json!([])));
    assert_eq!(at("Blocking", "block", "maxItems"), Some(json!(10_000)));
    assert_eq!(at("Blocking", "allow", "maxItems"), Some(json!(10_000)));
    assert_eq!(
        at("Blocking", "max_invalid_percent", "maximum"),
        Some(json!(100))
    );
    // No one value applies, so no default: the gate gives each source its own number.
    assert_eq!(at("Blocking", "max_source_bytes", "default"), None);
    assert_eq!(at("Blocking", "min_rules", "default"), None);
    assert_eq!(at("Blocking", "block_v4", "default"), None);
    assert_eq!(
        at("BlockingSource", "id", "pattern"),
        Some(json!("^[a-z0-9-]+$"))
    );
    assert_eq!(at("BlockingSource", "id", "maxLength"), Some(json!(40)));
    assert_eq!(
        at("BlockingSource", "url", "x-max-bytes"),
        Some(json!(2048))
    );
    assert_eq!(
        at("BlockingSource", "exceptions", "enum"),
        Some(json!(["source", "global", null]))
    );
    assert_eq!(
        at("BlockingSource", "exceptions", "default"),
        Some(json!("source"))
    );
    assert_eq!(
        at("BlockingSource", "action", "enum"),
        Some(json!(["block", "allow", null]))
    );
    assert_eq!(
        at("BlockingSource", "action", "default"),
        Some(json!("block"))
    );
    assert_eq!(
        at("BlockingSource", "subtree", "default"),
        Some(json!(true))
    );
    assert_eq!(
        at("BlockingSource", "format", "default"),
        Some(json!("auto"))
    );
    assert_eq!(at("BlockingSource", "refresh_hours", "default"), None);
    assert_eq!(at("BlockingEntry", "name", "minLength"), Some(json!(1)));
    assert_eq!(at("BlockingEntry", "note", "default"), None);
    assert_eq!(
        at("BlockingRegex", "action", "default"),
        Some(json!("block"))
    );
    assert_eq!(at("BlockingRegex", "invert", "default"), Some(json!(false)));
    assert_eq!(at("BlockingRegex", "qtype", "minItems"), Some(json!(1)));
    assert_eq!(at("BlockingRegex", "mode", "default"), None);
    let blocking = &document["paths"]["/api/blocking"]["get"]["responses"]["200"]["content"]["application/json"]
        ["schema"]["$ref"];
    assert_eq!(blocking, "#/components/schemas/Blocking");
    // The entries of the file refer to their components, and no component of the generic
    // names is left in the document.
    let schemas = document["components"]["schemas"].as_object().unwrap();
    for generic in ["Source", "Entry", "Regex"] {
        assert!(!schemas.contains_key(generic), "{generic}");
    }
}

/// The components that take rules, with their tables, and whether they are reads.
fn components() -> [(&'static str, Vec<Rule>, bool); 21] {
    let zones = settings::zone_defaults::RULES;
    let patch = [
        settings::Server::RULES,
        &super::patch_zone_rules(),
        settings::audit::RULES,
    ]
    .concat();
    [
        ("Server", settings::Server::RULES.to_vec(), true),
        ("ZoneDefaults", zones.to_vec(), true),
        ("Audit", settings::audit::RULES.to_vec(), true),
        ("Forward", settings::raw::Forward::RULES.to_vec(), true),
        (
            "NegativeTrustAnchor",
            settings::raw::NegativeTrustAnchor::RULES.to_vec(),
            true,
        ),
        ("Node", settings::Node::RULES.to_vec(), true),
        ("ServerPatch", patch, false),
        ("NodePatch", super::patch_node_rules(), false),
        ("Blocking", settings::Blocking::RULES.to_vec(), true),
        (
            "BlockingSource",
            settings::raw::Source::RULES.to_vec(),
            true,
        ),
        ("BlockingEntry", settings::raw::Entry::RULES.to_vec(), true),
        ("BlockingRegex", settings::raw::Regex::RULES.to_vec(), true),
        ("Clients", settings::clients::RULES.to_vec(), true),
        ("ClientsClient", settings::raw::Client::RULES.to_vec(), true),
        ("ClientsGroup", settings::raw::Group::RULES.to_vec(), true),
        ("ClientsPatch", settings::clients::RULES.to_vec(), false),
        ("SignIn", settings::sign_in::RULES.to_vec(), true),
        ("Oidc", settings::sign_in::OIDC_RULES.to_vec(), true),
        (
            "SignInPatch",
            [settings::sign_in::RULES, settings::sign_in::OIDC_RULES].concat(),
            false,
        ),
        (
            "ZoneTransfer",
            settings::raw::ZoneTransfer::RULES.to_vec(),
            true,
        ),
        (
            "TransferAllow",
            settings::raw::TransferAllow::RULES.to_vec(),
            true,
        ),
    ]
}

/// The keywords each kind of limit gives, written out by hand, each with the number
/// or the text the rule holds. `enum` is compared on its own, below, because the type decides
/// whether it holds `null`.
fn keywords(limit: &Limit) -> Vec<(&'static str, Option<Value>)> {
    match *limit {
        Limit::Range { least, most } => vec![
            ("minimum", Some(least.into())),
            ("maximum", Some(most.into())),
        ],
        Limit::AtLeast(least) => vec![("minimum", Some(least.into()))],
        Limit::Choices(_) => vec![("enum", None)],
        Limit::Length { least, most } => vec![
            ("minLength", Some(least.into())),
            ("maxLength", Some(most.into())),
        ],
        Limit::Bytes(most) => vec![("x-max-bytes", Some(most.into()))],
        Limit::Pattern(pattern) => vec![("pattern", Some(pattern.into()))],
        Limit::LeastItems(least) => vec![("minItems", Some(least.into()))],
        Limit::MostItems(most) | Limit::Tables(most) => vec![("maxItems", Some(most.into()))],
        Limit::ItemChoices(_) => vec![("uniqueItems", Some(true.into()))],
    }
}

const KEYWORDS: [&str; 11] = [
    "minimum",
    "maximum",
    "enum",
    "minLength",
    "maxLength",
    "pattern",
    "minItems",
    "maxItems",
    "x-max-bytes",
    "x-restart",
    "uniqueItems",
];

/// Each limit of each rule lands on its property, as the keyword with the value of the rule. A
/// keyword that no rule gives is on no property, but for the 0 that the derive gives an
/// unsigned type. A read has a `default` where the code or the rule gives one, and a body has
/// none.
#[test]
fn each_rule_reaches_its_property() {
    let document = document();
    for (component, rules, read) in components() {
        let properties = document["components"]["schemas"][component]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{component} has no properties"));
        for rule in &rules {
            let key = match component {
                "ZoneDefaults" => rule.setting.trim_start_matches("zones."),
                "Audit" => rule.setting.trim_start_matches("audit."),
                "Oidc" => rule.setting.trim_start_matches("oidc."),
                _ => rule.setting,
            };
            assert!(
                properties.contains_key(key),
                "{component}: no property {key}"
            );
        }
        for key in properties.keys() {
            let held = node(&document, component, key);
            let rule = rules.iter().find(|rule| {
                let setting = match component {
                    "ZoneDefaults" => rule.setting.strip_prefix("zones.").unwrap_or(""),
                    "Audit" => rule.setting.strip_prefix("audit.").unwrap_or(""),
                    "Oidc" => rule.setting.strip_prefix("oidc.").unwrap_or(""),
                    _ => rule.setting,
                };
                setting == key
            });
            let given: Vec<(&str, Option<Value>)> = rule
                .map(|rule| rule.limits.iter().flat_map(keywords).collect())
                .unwrap_or_default();
            let words = rule.and_then(|rule| {
                rule.limits.iter().find_map(|limit| match limit {
                    Limit::Choices(words) => Some(*words),
                    _ => None,
                })
            });
            for keyword in KEYWORDS {
                let wanted = given.iter().find(|(named, _)| *named == keyword);
                match (held.get(keyword), wanted) {
                    (None, Some(_)) => panic!("{component}.{key}: no {keyword}"),
                    (Some(value), Some((_, Some(wanted)))) => {
                        assert_eq!(value, wanted, "{component}.{key}: {keyword}");
                    }
                    (Some(value), None) if keyword == "minimum" && value == 0 => {}
                    (Some(_), None) if keyword == "x-restart" => {}
                    (Some(value), None) => {
                        panic!("{component}.{key}: {keyword} {value} with no rule")
                    }
                    (Some(_), Some((_, None))) | (None, None) => {}
                }
            }
            // `enum` holds the words of the rule, and `null` too where the type takes it.
            if let Some(words) = words {
                let nullable = held["type"]
                    .as_array()
                    .is_some_and(|kinds| kinds.contains(&json!("null")));
                let mut wanted: Vec<Value> = words.iter().map(|word| json!(word)).collect();
                if nullable {
                    wanted.push(Value::Null);
                }
                assert_eq!(
                    held["enum"],
                    Value::Array(wanted),
                    "{component}.{key}: enum"
                );
            }
            // The words of a list are on its entries, each entry once, and the list holds no
            // `enum` of its own. Only a list of closed words has an `enum` on its entries.
            let item_words = rule.and_then(|rule| {
                rule.limits.iter().find_map(|limit| match limit {
                    Limit::ItemChoices(words) => Some(*words),
                    _ => None,
                })
            });
            let wanted: Option<Value> = item_words
                .map(|words| Value::Array(words.iter().map(|word| json!(word)).collect()));
            assert_eq!(
                held.get("items").and_then(|items| items.get("enum")),
                wanted.as_ref(),
                "{component}.{key}: items.enum"
            );
            // The branch of `null` of a `oneOf` takes no keyword of a rule.
            if let Some(branches) = properties[key].get("oneOf").and_then(Value::as_array) {
                for branch in branches.iter().filter(|branch| branch["type"] == "null") {
                    for keyword in KEYWORDS.iter().chain(&["default"]) {
                        assert!(
                            branch.get(*keyword).is_none(),
                            "{component}.{key}: {keyword} on the branch of null"
                        );
                    }
                }
            }
            if !read {
                assert!(
                    held.get("default").is_none(),
                    "{component}.{key}: a default"
                );
            }
        }
        // A block or allow entry is a read with no default: its name is required, and its note
        // is free text. So is a client, and the two lists of `clients.toml`. So are the rules
        // of a transfer, whose one key is required.
        if read
            && ![
                "BlockingEntry",
                "Clients",
                "ClientsClient",
                "ZoneTransfer",
                "TransferAllow",
            ]
            .contains(&component)
        {
            let defaults = properties
                .keys()
                .filter(|key| node(&document, component, key).get("default").is_some())
                .count();
            assert!(defaults > 0, "{component} has no default");
        }
    }
}

/// Whether the schema of a property takes `null`: a type list that holds it, or a branch of it.
fn takes_null(property: &Value) -> bool {
    let listed = |schema: &Value| {
        schema["type"] == "null"
            || schema["type"]
                .as_array()
                .is_some_and(|kinds| kinds.contains(&json!("null")))
    };
    listed(property)
        || ["oneOf", "anyOf"].iter().any(|keyword| {
            property[*keyword]
                .as_array()
                .is_some_and(|branches| branches.iter().any(listed))
        })
}

/// The component that a property refers to, itself or through the items of its array.
fn referred<'a>(document: &'a Value, property: &Value) -> Option<&'a Value> {
    let mut nodes = vec![property, &property["items"]];
    for keyword in ["oneOf", "anyOf"] {
        if let Some(branches) = property[keyword].as_array() {
            for branch in branches {
                nodes.extend([branch, &branch["items"]]);
            }
        }
    }
    let reference = nodes.iter().find_map(|node| node["$ref"].as_str())?;
    let name = reference.strip_prefix("#/components/schemas/")?;
    Some(&document["components"]["schemas"][name])
}

/// Each `null` of `example` sits on a property whose schema takes `null`, through the entries
/// of its arrays of tables. Answers how many it checked.
fn nulls_are_allowed(document: &Value, schema: &Value, example: &Value, at: &str) -> usize {
    let mut checked = 0;
    for (key, value) in example.as_object().unwrap() {
        let property = &schema["properties"][key.as_str()];
        assert!(!property.is_null(), "{at}.{key} is in no schema");
        match value {
            Value::Null => {
                assert!(
                    takes_null(property),
                    "{at}.{key} is null, and its schema refuses it"
                );
                checked += 1;
            }
            Value::Array(entries) => {
                for entry in entries.iter().filter(|entry| entry.is_object()) {
                    let component = referred(document, property).unwrap();
                    checked +=
                        nulls_are_allowed(document, component, entry, &format!("{at}.{key}"));
                }
            }
            _ => {}
        }
    }
    checked
}

/// The example of `GET /api/blocking` sends `null` for a key with no one value, and the schema
/// of each such key says it takes `null`.
#[test]
fn each_null_of_the_blocking_example_is_one_the_schema_takes() {
    let document = document();
    let answer = &document["paths"]["/api/blocking"]["get"]["responses"]["200"]["content"]["application/json"];
    let schema = referred(&document, &answer["schema"]).unwrap();
    let checked = nulls_are_allowed(&document, schema, &answer["example"], "Blocking");
    // The control: the example holds nulls of the file and of a source, so the walk reached both.
    assert_eq!(
        checked, 17,
        "eight of the file and nine of its source, `action` of a block source included"
    );
    assert!(!takes_null(&json!({"type": "integer"})));
}

/// The `required` list of a component, sorted, from a schema as JSON.
fn required_of(schema: &Value) -> Vec<String> {
    let mut keys: Vec<String> = schema["required"]
        .as_array()
        .map(|keys| {
            keys.iter()
                .map(|key| key.as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default();
    keys.sort_unstable();
    keys
}

/// The sorted names of the properties of a schema as JSON.
fn keys_of(schema: &Value) -> Vec<String> {
    let mut keys: Vec<String> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort_unstable();
    keys
}

/// The schema that the derive gives the type of `component`, before the modifier.
fn derived(component: &str) -> Value {
    use utoipa::PartialSchema;
    let schema = match component {
        "Server" => settings::raw::Server::schema(),
        "ZoneDefaults" => settings::raw::ZoneDefaults::schema(),
        "Audit" => settings::raw::Audit::schema(),
        "Forward" => settings::raw::Forward::schema(),
        "NegativeTrustAnchor" => settings::raw::NegativeTrustAnchor::schema(),
        "Node" => settings::raw::Node::schema(),
        "ServerPatch" => crate::routes::ServerPatch::schema(),
        "NodePatch" => NodePatch::schema(),
        "Blocking" => settings::raw::Blocking::schema(),
        "BlockingSource" => settings::raw::Source::schema(),
        "BlockingEntry" => settings::raw::Entry::schema(),
        "BlockingRegex" => settings::raw::Regex::schema(),
        "Clients" => settings::raw::Clients::schema(),
        "ClientsClient" => settings::raw::Client::schema(),
        "ClientsGroup" => settings::raw::Group::schema(),
        "ClientsPatch" => ClientsPatch::schema(),
        "SignIn" => settings::raw::SignIn::schema(),
        "Oidc" => settings::raw::Oidc::schema(),
        "SignInPatch" => crate::routes::SignInPatch::schema(),
        "ZoneTransfer" => settings::raw::ZoneTransfer::schema(),
        "TransferAllow" => settings::raw::TransferAllow::schema(),
        _ => panic!("no type for {component}"),
    };
    serde_json::to_value(schema).unwrap()
}

/// Each component requires what its derive requires and the keys that its rules mark, and
/// nothing else: so a component of `server.toml` or `node.toml` keeps the list it had. No key
/// that it requires takes `null`. Break: leave out `without_null`.
#[test]
fn a_component_requires_what_its_rules_mark() {
    let document = document();
    for (component, rules, _) in components() {
        let mut wanted = required_of(&derived(component));
        // The read of the blocking file gives every key, `gate_defaults` too, so it requires each.
        if component == "Blocking" {
            wanted = keys_of(&derived(component));
            wanted.push(String::from("gate_defaults"));
        }
        wanted.extend(
            rules
                .iter()
                .filter(|rule| rule.required)
                .map(|rule| rule.setting.to_owned()),
        );
        wanted.sort_unstable();
        wanted.dedup();
        let schema = &document["components"]["schemas"][component];
        let held = required_of(schema);
        assert_eq!(held, wanted, "{component}");
        // A key that the component requires never takes `null`, but a key of the read of the
        // blocking file does: `null` is where no one value applies.
        for key in held.iter().filter(|_| component != "Blocking") {
            let property = &schema["properties"][key.as_str()];
            assert!(
                !crate::reference::nullable(property),
                "{component}.{key}: {property}"
            );
        }
    }
    let held = |component: &str| required_of(&document["components"]["schemas"][component]);
    assert_eq!(held("BlockingSource"), ["id"]);
    assert_eq!(held("BlockingEntry"), ["name"]);
    assert_eq!(held("BlockingRegex"), ["pattern"]);
    let mut every = keys_of(&derived("Blocking"));
    every.push(String::from("gate_defaults"));
    every.sort_unstable();
    assert_eq!(held("Blocking"), every);
    assert_eq!(held("ClientsClient"), ["name"]);
    assert_eq!(held("ClientsGroup"), ["name", "sources"]);
    // A rule names `from`, `key`, `client_certificate`, or more than one, so none is required
    // alone.
    assert!(held("TransferAllow").is_empty());
    assert!(held("Clients").is_empty());
}

/// The required keys of each entry of `clients.toml` are the ones the check refuses an entry
/// without. The smallest client holds its name and one selector, which is any of the three
/// lists, so no list is required alone. The smallest group holds its name and its sources.
#[test]
fn the_check_refuses_a_client_or_a_group_without_a_required_key() {
    let document = document();
    let check = |text: &str| {
        settings::clients::from_text(text, std::path::Path::new("/etc/tadoru/clients.toml"))
    };
    let selector = "addresses = [\"192.0.2.10\"]";
    let tables: [(&str, &str, Vec<&str>); 2] = [
        ("ClientsClient", "client", vec!["name = \"tv\"", selector]),
        (
            "ClientsGroup",
            "group",
            vec!["name = \"kids\"", "sources = \"all\""],
        ),
    ];
    for (component, table, lines) in tables {
        let text = |lines: &[&str]| format!("[[{table}]]\n{}\n", lines.join("\n"));
        assert!(check(&text(&lines)).is_ok(), "{table}: {}", text(&lines));
        let required = required_of(&document["components"]["schemas"][component]);
        let key_of = |line: &str| line.split(' ').next().unwrap().to_owned();
        for line in &lines {
            let rest: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|other| other != line)
                .collect();
            assert!(
                check(&text(&rest)).is_err(),
                "{table} without {line} was taken"
            );
            assert_eq!(
                required.contains(&key_of(line)),
                *line != selector,
                "{table}: {line}"
            );
        }
    }
    // Any one of the three lists is a selector.
    for other in [
        "subnets = [\"198.51.100.0/24\"]",
        "arrived_on = [\"10.9.9.1\"]",
    ] {
        assert!(check(&format!("[[client]]\nname = \"tv\"\n{other}\n")).is_ok());
    }
}

/// The required keys of each entry of `blocking.toml` are the ones the check refuses an entry
/// without. The smallest entry that the check takes holds the required keys alone, and for a
/// source one of `url` and `path`, which the schema says in their descriptions: neither and
/// both are refused.
#[test]
fn the_check_refuses_an_entry_without_a_required_key_alone() {
    let document = document();
    let check = |text: &str| {
        settings::Blocking::from_text(text, std::path::Path::new("/etc/tadoru/blocking.toml"))
    };
    let url = "url = \"https://lists.example.net/ours.txt\"";
    let tables: [(&str, &str, Vec<&str>); 4] = [
        ("BlockingSource", "source", vec!["id = \"ours\"", url]),
        ("BlockingEntry", "block", vec!["name = \"ads.example.com\""]),
        ("BlockingEntry", "allow", vec!["name = \"ads.example.com\""]),
        ("BlockingRegex", "regex", vec!["pattern = \"^ads\""]),
    ];
    for (component, table, lines) in tables {
        let text = |lines: &[&str]| format!("[[{table}]]\n{}\n", lines.join("\n"));
        assert!(check(&text(&lines)).is_ok(), "{table}: {}", text(&lines));
        let required = required_of(&document["components"]["schemas"][component]);
        let key_of = |line: &str| line.split(' ').next().unwrap().to_owned();
        for line in &lines {
            let rest: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|other| other != line)
                .collect();
            let refused = check(&text(&rest)).is_err();
            assert!(refused, "{table} without {line} was taken");
            if *line != url {
                assert!(
                    required.contains(&key_of(line)),
                    "{table}: {line} is not required"
                );
            }
        }
        let optional: Vec<String> = lines
            .iter()
            .map(|line| key_of(line))
            .filter(|key| !required.contains(key))
            .collect();
        let wanted: &[&str] = if table == "source" { &["url"] } else { &[] };
        assert_eq!(optional, wanted, "{table}");
    }
    let both = format!("[[source]]\nid = \"ours\"\n{url}\npath = \"lists/ours.txt\"\n");
    assert!(check(&both).is_err());
    for key in ["url", "path"] {
        let description = node(&document, "BlockingSource", key)["description"]
            .as_str()
            .or_else(|| {
                document["components"]["schemas"]["BlockingSource"]["properties"][key]
                        ["description"]
                        .as_str()
            })
            .unwrap();
        assert!(
            description.contains("One of `url` or `path`, never both"),
            "{key}: {description}"
        );
    }
}

/// `x-restart` is on exactly the eleven settings of `node.toml` that need a restart and the three
/// of the retention of `server.toml`, in each read and in each body, and on no other property of
/// any component. Break: leave the mark off a setting of the retention.
#[test]
fn a_restart_is_named_on_exactly_its_settings() {
    let document = document();
    for (component, _, _) in components() {
        let properties = document["components"]["schemas"][component]["properties"]
            .as_object()
            .unwrap();
        let mut named: Vec<&str> = properties
            .keys()
            .filter(|key| node(&document, component, key).get("x-restart") == Some(&json!(true)))
            .map(String::as_str)
            .collect();
        named.sort_unstable();
        let wanted: &[&str] = match component {
            "Node" | "NodePatch" => &[
                "clock_grace_minutes",
                "http3_listen",
                "http_listen",
                "https_listen",
                "listen",
                "metrics_listen",
                "quic_listen",
                "telemetry_memory_mib",
                "telemetry_storage",
                "tls_listen",
                "udp_workers",
            ],
            "Server" | "ServerPatch" => {
                &["retention_days", "retention_mib", "stats_retention_days"]
            }
            _ => &[],
        };
        assert_eq!(named, wanted, "{component}");
    }
}

/// A default of a read is the value that the code runs with, and a default of an entry is the
/// one its rule names.
#[test]
fn a_default_of_a_read_is_the_value_that_runs() {
    let document = document();
    let default =
        |component: &str, key: &str| node(&document, component, key).get("default").cloned();
    assert_eq!(default("Node", "listen"), Some(json!(["127.0.0.1:5300"])));
    assert_eq!(
        default("Node", "metrics_listen"),
        Some(json!("127.0.0.1:9153"))
    );
    assert_eq!(default("Node", "tls_certificate_file"), None);
    assert_eq!(
        default("Node", "clock_synchronized_file"),
        Some(json!("/run/systemd/timesync/synchronized"))
    );
    assert_eq!(default("ZoneDefaults", "serial"), Some(json!("increment")));
    assert_eq!(default("ZoneDefaults", "name_server"), None);
    assert_eq!(default("Audit", "keep_days"), Some(json!(365)));
    assert_eq!(default("NegativeTrustAnchor", "probe"), Some(json!(true)));
    assert_eq!(default("NegativeTrustAnchor", "until"), None);
    assert_eq!(default("Forward", "rebind_protection"), Some(json!(true)));
    // A read gives `enabled` as a bool, and the schema says its default.
    assert_eq!(default("Blocking", "enabled"), Some(json!(true)));
    assert_eq!(default("Blocking", "block_report"), Some(json!(true)));
}

/// One rule for the two bodies of the files of lists. A key at the top of the body has no
/// `default`, because a key left out stays as it is. Each list refers to the component of its
/// entry, which the read shares and which carries the `default` of each rule, because a list
/// replaces every block, so a key that an entry leaves out takes it.
#[test]
fn a_body_of_lists_has_no_default_at_the_top_and_its_entries_do() {
    let document = document();
    let schemas = &document["components"]["schemas"];
    // The path, the component of the body, and each list with the component of its entry.
    type Body<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);
    let bodies: [Body; 2] = [
        (
            "/api/blocking",
            "BlockingPatch",
            &[
                ("source", "BlockingSource"),
                ("block", "BlockingEntry"),
                ("allow", "BlockingEntry"),
                ("regex", "BlockingRegex"),
            ],
        ),
        (
            "/api/clients",
            "ClientsPatch",
            &[("client", "ClientsClient"), ("group", "ClientsGroup")],
        ),
    ];
    for (path, body, lists) in bodies {
        let named = &document["paths"][path]["patch"]["requestBody"]["content"]["application/json"]
            ["schema"]["$ref"];
        assert_eq!(*named, format!("#/components/schemas/{body}"));
        let properties = schemas[body]["properties"].as_object().unwrap();
        for (key, property) in properties {
            let held = property.to_string();
            assert!(!held.contains("\"default\""), "{body}.{key}: {held}");
        }
        for (list, entry) in lists {
            let held = properties[*list].to_string();
            assert!(
                held.contains(&format!("\"#/components/schemas/{entry}\"")),
                "{body}.{list}: {held}"
            );
        }
    }
    let at = |component: &str, key: &str, keyword: &str| {
        node(&document, component, key).get(keyword).cloned()
    };
    assert_eq!(at("ClientsGroup", "blocking", "default"), Some(json!(true)));
    assert_eq!(at("BlockingRegex", "invert", "default"), Some(json!(false)));
    assert_eq!(
        at("BlockingPatch", "refresh_hours", "minimum"),
        Some(json!(1))
    );
    assert_eq!(at("ClientsPatch", "group", "maxItems"), Some(json!(64)));
    assert_eq!(at("ClientsPatch", "client", "maxItems"), Some(json!(256)));
    assert_eq!(at("Clients", "group", "maxItems"), Some(json!(64)));
    assert_eq!(at("ClientsClient", "name", "maxLength"), Some(json!(40)));
    assert_eq!(at("ClientsClient", "subnets", "maxItems"), Some(json!(64)));
    assert_eq!(
        at("ClientsGroup", "private_relay", "enum"),
        Some(json!(["allow", "block", null]))
    );
    assert_eq!(required_of(&schemas["ClientsClient"]), ["name"]);
    assert_eq!(required_of(&schemas["ClientsGroup"]), ["name", "sources"]);
}

/// The four settings of the proxy in the read of the node and in its body: the words of
/// `outbound_proxy_for` on its entries, each once, with the three kinds of the default in the
/// read alone, and a user of 1 to 255 bytes that a body can clear with `null`. None waits for
/// a restart. Break: put `enum` on the list, or a default in the body.
#[test]
fn the_settings_of_the_proxy_reach_the_schema() {
    let document = document();
    let words = json!(["blocklists", "acme", "updates", "forwarders", "sign-in"]);
    for component in ["Node", "NodePatch"] {
        let kinds = node(&document, component, "outbound_proxy_for");
        assert_eq!(kinds["items"]["enum"], words, "{component}");
        assert_eq!(kinds["uniqueItems"], json!(true), "{component}");
        assert_eq!(kinds["maxItems"], json!(5), "{component}");
        assert!(kinds.get("enum").is_none(), "{component}");
        let user = node(&document, component, "outbound_proxy_user");
        assert_eq!(user["minLength"], json!(1), "{component}");
        assert_eq!(user["x-max-bytes"], json!(255), "{component}");
        let bypass = node(&document, component, "outbound_proxy_bypass");
        assert_eq!(bypass["maxItems"], json!(64), "{component}");
        for key in [
            "outbound_proxy",
            "outbound_proxy_for",
            "outbound_proxy_bypass",
            "outbound_proxy_user",
        ] {
            let held = node(&document, component, key);
            assert!(held.get("x-restart").is_none(), "{component}.{key}");
        }
    }
    assert_eq!(
        node(&document, "Node", "outbound_proxy_for")["default"],
        json!(["blocklists", "acme", "updates"])
    );
    assert!(
        node(&document, "NodePatch", "outbound_proxy_for")
            .get("default")
            .is_none()
    );
    assert_eq!(
        node(&document, "Node", "outbound_proxy")["default"],
        json!("")
    );
    let patched =
        &document["components"]["schemas"]["NodePatch"]["properties"]["outbound_proxy_user"];
    assert!(
        patched.to_string().contains("\"null\""),
        "a body clears the user with null: {patched}"
    );
}
