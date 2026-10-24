//! The rules of each setting, written into the schema of the files (`03-settings-forms.md`).
//!
//! `config::rules` holds what `config` checks about each setting. This modifier writes it into the
//! document as keywords of JSON Schema 2020-12, so a form draws its limits, its closed choices and
//! its defaults from the schema rather than from a table of its own. It changes the document, not
//! the types, and the description of each setting stays its doc comment.

use config::rules::{Applies, Limit, Rule};
use serde_json::{Map, Value};

/// Fills each property of the components of the files from its rule.
///
/// The reads, `Server`, `ZoneDefaults`, `Node`, `Forward` and `NegativeTrustAnchor`, get the limits
/// and `default`. The bodies, `ServerPatch` and `NodePatch`, get the limits alone: in a body, a key
/// that is left out means "leave it alone", not "the default".
pub struct SettingRules;

/// Where the default of each key of a component comes from.
enum Defaults {
    /// The value of the key in this object, which the code gives. A `null` there gives none.
    Code(Value),
    /// The `default` of each rule, for a key of one entry of an array of tables.
    Rules,
    /// A body, which takes no `default`.
    None,
}

/// The JSON of what `config` runs with where a file says nothing, or `Null` with an error logged.
fn defaults_of<T: serde::Serialize>(file: &str, raw: T) -> Value {
    serde_json::to_value(raw).unwrap_or_else(|error| {
        tracing::error!(file, %error, "the defaults of the file did not serialize, so the schema names none");
        Value::Null
    })
}

// A step that cannot run logs an error and leaves the document as the derive wrote it, because a
// document with fewer keywords still serves. The tests of this module are the gate: they read the
// document and fail on each rule that does not reach it.
impl utoipa::Modify for SettingRules {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let Some(components) = openapi.components.as_mut() else {
            tracing::error!("the document has no components, so no setting gets its rules");
            return;
        };
        let server = defaults_of(
            "server.toml",
            config::raw::Server::from(&config::Server::default()),
        );
        let node = defaults_of(
            "node.toml",
            config::raw::Node::from(&config::Node::default()),
        );
        let zones = server.get("zones").cloned().unwrap_or_default();
        let zone_rules = config::zone_defaults::RULES;
        let tables: [(&str, &[&[Rule]], Defaults); 7] = [
            ("Server", &[config::Server::RULES], Defaults::Code(server)),
            ("ZoneDefaults", &[zone_rules], Defaults::Code(zones)),
            ("Forward", &[config::raw::Forward::RULES], Defaults::Rules),
            (
                "NegativeTrustAnchor",
                &[config::raw::NegativeTrustAnchor::RULES],
                Defaults::Rules,
            ),
            ("Node", &[config::Node::RULES], Defaults::Code(node)),
            (
                "ServerPatch",
                &[config::Server::RULES, zone_rules],
                Defaults::None,
            ),
            ("NodePatch", &[config::Node::RULES], Defaults::None),
        ];
        for (name, rules, defaults) in tables {
            let filled = fill_component(components, name, rules, &defaults);
            debug_assert!(filled > 0, "no property of {name} took a rule");
        }
    }
}

/// Fill the properties of the component `name` from `rules`, and answer how many took a rule.
fn fill_component(
    components: &mut utoipa::openapi::Components,
    name: &str,
    rules: &[&[Rule]],
    defaults: &Defaults,
) -> usize {
    let Some(schema) = components.schemas.get_mut(name) else {
        tracing::error!(component = name, "the document has no such component");
        return 0;
    };
    let mut written = match serde_json::to_value(&*schema) {
        Ok(written) => written,
        Err(error) => {
            tracing::error!(component = name, %error, "the schema did not serialize");
            return 0;
        }
    };
    let Some(properties) = written.get_mut("properties").and_then(Value::as_object_mut) else {
        tracing::error!(component = name, "the schema has no properties");
        return 0;
    };
    let mut filled = 0;
    for rule in rules.iter().flat_map(|table| table.iter()) {
        // `ZoneDefaults` holds the keys of `[zones]` without the prefix, and `ServerPatch` holds
        // them by their dotted names, as the rules do.
        let key = match name {
            "ZoneDefaults" => rule.setting.strip_prefix("zones.").unwrap_or(rule.setting),
            _ => rule.setting,
        };
        let Some(property) = properties.get_mut(key) else {
            tracing::error!(component = name, setting = key, "a rule names no property");
            continue;
        };
        let default = match defaults {
            Defaults::Code(values) => values.get(key).filter(|value| !value.is_null()).cloned(),
            Defaults::Rules => rule.default.and_then(json_of_toml),
            Defaults::None => None,
        };
        fill(property, rule, default);
        filled += 1;
    }
    match serde_json::from_value(written) {
        Ok(read) => *schema = read,
        Err(error) => {
            tracing::error!(component = name, %error, "the filled schema did not read back");
            return 0;
        }
    }
    filled
}

/// The keywords of `rule`, and `default` where it is given, on the node of `property` that holds
/// the type of its value. An `Option` gives either a type list with `null`, or a `oneOf` with a
/// branch of `null`.
fn fill(property: &mut Value, rule: &Rule, default: Option<Value>) {
    let node = match property.get("oneOf").and_then(Value::as_array) {
        Some(branches) => {
            let at = branches
                .iter()
                .position(|branch| branch.get("type").and_then(Value::as_str) != Some("null"));
            match at {
                Some(at) => &mut property["oneOf"][at],
                None => property,
            }
        }
        None => property,
    };
    let takes_null = node
        .get("type")
        .and_then(Value::as_array)
        .is_some_and(|kinds| kinds.iter().any(|kind| kind == "null"));
    let Some(node) = node.as_object_mut() else {
        return;
    };
    for limit in rule.limits {
        keywords_of(node, limit, takes_null);
    }
    if rule.applies == Applies::SometimesAfterRestart {
        node.insert(String::from("x-restart"), Value::Bool(true));
    }
    if let Some(default) = default {
        node.insert(String::from("default"), default);
    }
}

/// The keywords of one limit (`03-settings-forms.md`, "The schema"). `AtLeast` replaces the 0 that
/// the derive gives an unsigned type.
fn keywords_of(node: &mut Map<String, Value>, limit: &Limit, takes_null: bool) {
    let mut set = |keyword: &str, value: Value| {
        node.insert(String::from(keyword), value);
    };
    match *limit {
        Limit::Range { least, most } => {
            set("minimum", least.into());
            set("maximum", most.into());
        }
        Limit::AtLeast(least) => set("minimum", least.into()),
        Limit::Choices(words) => {
            let mut choices: Vec<Value> = words.iter().map(|word| (*word).into()).collect();
            // `enum` holds the whole value, so a property that takes `null` lists it too.
            if takes_null {
                choices.push(Value::Null);
            }
            set("enum", Value::Array(choices));
        }
        Limit::Length { least, most } => {
            set("minLength", least.into());
            set("maxLength", most.into());
        }
        Limit::Bytes(most) => set("x-max-bytes", most.into()),
        Limit::Pattern(pattern) => set("pattern", pattern.into()),
        Limit::LeastItems(least) => set("minItems", least.into()),
        Limit::MostItems(most) | Limit::Tables(most) => set("maxItems", most.into()),
    }
}

/// A default of a rule, which is TOML text, as JSON. Only a string, a boolean and a number have a
/// spelling in both, and a rule names nothing else today.
fn json_of_toml(text: &str) -> Option<Value> {
    match text.parse::<toml_edit::Value>().ok()? {
        toml_edit::Value::String(word) => Some(Value::String(word.into_value())),
        toml_edit::Value::Boolean(flag) => Some(Value::Bool(flag.into_value())),
        toml_edit::Value::Integer(number) => Some(Value::from(number.into_value())),
        _ => None,
    }
}

/// The body of `PATCH /api/node`: the settings of `node.toml`, as `Node` lists them.
///
/// Its own component, so the limits of the settings reach the body and their defaults do not. A
/// key that a body leaves out stays as it is, and a `default` there would say the opposite.
pub(crate) struct NodePatch;

impl utoipa::PartialSchema for NodePatch {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::RefOr;
        use utoipa::openapi::schema::Schema;
        let mut file = <config::raw::Node as utoipa::PartialSchema>::schema();
        if let RefOr::T(Schema::Object(object)) = &mut file {
            object.description = Some(String::from(
                "The body of `PATCH /api/node`: the settings of `node.toml` to change. A key that \
                 the body leaves out stays as it is, and a key sent as `null` goes back to its \
                 default.",
            ));
        }
        file
    }
}

impl utoipa::ToSchema for NodePatch {
    fn schemas(
        schemas: &mut Vec<(
            String,
            utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
        )>,
    ) {
        <config::raw::Node as utoipa::ToSchema>::schemas(schemas);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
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

    /// The values of the Testing section of `03-settings-forms.md`, written by hand.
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
        assert_eq!(at("Node", "listen", "x-restart"), None);
        assert_eq!(
            at("Node", "name", "pattern"),
            Some(json!("^[A-Za-z0-9_.-]+$"))
        );
        assert_eq!(at("Node", "name", "minLength"), Some(json!(1)));
        assert_eq!(at("Node", "name", "maxLength"), Some(json!(63)));
        assert_eq!(at("Node", "name", "default"), None);
        assert_eq!(at("Server", "forward", "maxItems"), Some(json!(32)));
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

    /// The components that take rules, with their tables, and whether they are reads.
    fn components() -> [(&'static str, Vec<Rule>, bool); 7] {
        let zones = config::zone_defaults::RULES;
        let patch = [config::Server::RULES, zones].concat();
        [
            ("Server", config::Server::RULES.to_vec(), true),
            ("ZoneDefaults", zones.to_vec(), true),
            ("Forward", config::raw::Forward::RULES.to_vec(), true),
            (
                "NegativeTrustAnchor",
                config::raw::NegativeTrustAnchor::RULES.to_vec(),
                true,
            ),
            ("Node", config::Node::RULES.to_vec(), true),
            ("ServerPatch", patch, false),
            ("NodePatch", config::Node::RULES.to_vec(), false),
        ]
    }

    /// The keywords each kind of limit gives, written by hand from the Design (`03-settings-forms.md`,
    /// "The schema"), each with the number or the text the rule holds. `enum` is compared on its
    /// own, below, because the type decides whether it holds `null`.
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
        }
    }

    const KEYWORDS: [&str; 10] = [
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
            if read {
                let defaults = properties
                    .keys()
                    .filter(|key| node(&document, component, key).get("default").is_some())
                    .count();
                assert!(defaults > 0, "{component} has no default");
            }
        }
    }

    /// `x-restart` is on exactly the three settings that `03-settings-forms.md` names, in the read
    /// of `node.toml` and in its body, and on no other property of any component.
    #[test]
    fn a_restart_is_named_on_exactly_its_settings() {
        let document = document();
        for (component, _, _) in components() {
            let properties = document["components"]["schemas"][component]["properties"]
                .as_object()
                .unwrap();
            let mut named: Vec<&str> = properties
                .keys()
                .filter(|key| {
                    node(&document, component, key).get("x-restart") == Some(&json!(true))
                })
                .map(String::as_str)
                .collect();
            named.sort_unstable();
            let wanted: &[&str] = match component {
                "Node" | "NodePatch" => &["clock_grace_minutes", "metrics_listen", "udp_workers"],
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
        assert_eq!(default("NegativeTrustAnchor", "probe"), Some(json!(true)));
        assert_eq!(default("NegativeTrustAnchor", "until"), None);
        assert_eq!(default("Forward", "rebind_protection"), Some(json!(true)));
    }
}
