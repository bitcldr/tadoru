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
/// The reads, `Server`, `ZoneDefaults`, `Node`, `Forward`, `NegativeTrustAnchor`, `Blocking`,
/// `BlockingSource`, `BlockingEntry`, `BlockingRegex`, `Clients`, `ClientsClient`,
/// `ClientsGroup`, `ZoneTransfer` and `TransferAllow`, get the limits and `default`. The bodies, `ServerPatch`, `NodePatch`,
/// `BlockingPatch` and `ClientsPatch`, get the limits alone: in a body, a key that is left out
/// means "leave it alone", not "the default". The entries of a list keep their defaults in a body
/// too, because a list replaces every block, so a key that an entry leaves out takes its default.
pub struct SettingRules;

/// Where the default of each key of a component comes from.
enum Defaults {
    /// The value of the key in this object, which the code gives. A `null` there gives none.
    Code(Value),
    /// The `default` of each rule, for a key of one entry of an array of tables.
    Rules,
    /// A body, which takes no `default`, or a read whose keys have none.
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
        let blocking = defaults_of(
            "blocking.toml",
            config::raw::Blocking::from(&config::Blocking::default()),
        );
        let zones = server.get("zones").cloned().unwrap_or_default();
        let zone_rules = config::zone_defaults::RULES;
        let patch_zone_rules = patch_zone_rules();
        let client = config::raw::Client::RULES;
        let group = config::raw::Group::RULES;
        let tables: [(&str, &[&[Rule]], Defaults); 18] = [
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
                &[config::Server::RULES, &patch_zone_rules],
                Defaults::None,
            ),
            (
                "ZoneTransfer",
                &[config::raw::ZoneTransfer::RULES],
                Defaults::Rules,
            ),
            (
                "TransferAllow",
                &[config::raw::TransferAllow::RULES],
                Defaults::Rules,
            ),
            ("NodePatch", &[config::Node::RULES], Defaults::None),
            ("BlockingPatch", &[config::Blocking::RULES], Defaults::None),
            (
                "Blocking",
                &[config::Blocking::RULES],
                Defaults::Code(blocking),
            ),
            (
                "BlockingSource",
                &[config::raw::Source::RULES],
                Defaults::Rules,
            ),
            (
                "BlockingEntry",
                &[config::raw::Entry::RULES],
                Defaults::Rules,
            ),
            (
                "BlockingRegex",
                &[config::raw::Regex::RULES],
                Defaults::Rules,
            ),
            ("Clients", &[config::clients::RULES], Defaults::None),
            ("ClientsClient", &[client], Defaults::Rules),
            ("ClientsGroup", &[group], Defaults::Rules),
            ("ClientsPatch", &[config::clients::RULES], Defaults::None),
        ];
        for (name, rules, defaults) in tables {
            let filled = fill_component(components, name, rules, &defaults);
            debug_assert!(filled > 0, "no property of {name} took a rule");
        }
    }
}

/// The rules of `[zones]` that the body of `PATCH /api/server` holds. The table of transfers,
/// `zones.transfer`, goes by the list that it holds, `zones.transfer.allow`, with the rule of
/// `allow` of the table, as the body names it.
fn patch_zone_rules() -> Vec<Rule> {
    let path = std::path::Path::new(config::server::FILE);
    let mut rules: Vec<Rule> = config::zone_defaults::RULES
        .iter()
        .filter(|rule| config::rules::array_inside(path, rule.setting).is_none())
        .copied()
        .collect();
    rules.extend(
        config::raw::ZoneTransfer::RULES
            .iter()
            .filter(|rule| rule.setting == "allow")
            .map(|rule| Rule {
                setting: "zones.transfer.allow",
                ..*rule
            }),
    );
    rules
}

/// `property` with no `null`: out of a list of types, and out of the branches of a `oneOf`, the
/// two forms of an `Option` that utoipa writes.
fn without_null(property: &mut Value) {
    let types = property.get("type").and_then(Value::as_array).map(|types| {
        types
            .iter()
            .filter(|named| *named != "null")
            .cloned()
            .collect::<Vec<_>>()
    });
    match types.as_deref() {
        Some([only]) => property["type"] = only.clone(),
        Some(many) => property["type"] = Value::Array(many.to_vec()),
        None => {}
    }
    if let Some(branches) = property.get_mut("oneOf").and_then(Value::as_array_mut) {
        branches.retain(|branch| branch["type"] != "null");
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
    // A key that an entry of an array of tables cannot leave out joins what the derive requires.
    let marked: Vec<Value> = rules
        .iter()
        .flat_map(|table| table.iter())
        .filter(|rule| rule.required)
        .map(|rule| Value::from(rule.setting))
        .collect();
    if !marked.is_empty()
        && let Some(object) = written.as_object_mut()
    {
        let required = object
            .entry("required")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(keys) = required.as_array_mut() {
            for key in &marked {
                if !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
        }
    }
    // Such a key never reads as `null` either, so its schema takes no `null`, and a client
    // generated from the document gets its plain kind (review A-ZR-002).
    if let Some(properties) = written.get_mut("properties").and_then(Value::as_object_mut) {
        for key in marked.iter().filter_map(Value::as_str) {
            if let Some(property) = properties.get_mut(key) {
                without_null(property);
            }
        }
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
        // The words go on each entry, and each entry once, so `enum` never holds the list.
        Limit::ItemChoices(words) => {
            let choices: Vec<Value> = words.iter().map(|word| (*word).into()).collect();
            match node.get_mut("items").and_then(Value::as_object_mut) {
                Some(items) => {
                    items.insert(String::from("enum"), Value::Array(choices));
                }
                None => {
                    let mut items = Map::new();
                    items.insert(String::from("type"), Value::from("string"));
                    items.insert(String::from("enum"), Value::Array(choices));
                    node.insert(String::from("items"), Value::Object(items));
                }
            }
            node.insert(String::from("uniqueItems"), Value::Bool(true));
        }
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

/// The body of `PATCH /api/blocking`: the settings of `blocking.toml`, as `Blocking` lists them.
///
/// Its own component, as `NodePatch` is, so the limits of the settings reach the body and their
/// defaults do not. The entries of the four lists keep their components, with the `default` of
/// each key: a list replaces the whole array, so a key that an entry leaves out does take it.
pub(crate) struct BlockingPatch;

impl utoipa::PartialSchema for BlockingPatch {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::RefOr;
        use utoipa::openapi::schema::Schema;
        let mut file = <config::raw::Blocking as utoipa::PartialSchema>::schema();
        if let RefOr::T(Schema::Object(object)) = &mut file {
            object.description = Some(String::from(
                "The body of `PATCH /api/blocking`: the settings of `blocking.toml` to change. A \
                 key that the body leaves out stays as it is, and a key sent as `null` goes back \
                 to its default. `source`, `block`, `allow` and `regex` take the whole list and \
                 replace every block of it: the comment lines above each block stay by place, \
                 and those inside a block are lost. A list equal to the one that runs changes \
                 nothing, and an empty list or `null` takes every block out.",
            ));
        }
        file
    }
}

impl utoipa::ToSchema for BlockingPatch {
    fn schemas(
        schemas: &mut Vec<(
            String,
            utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
        )>,
    ) {
        <config::raw::Blocking as utoipa::ToSchema>::schemas(schemas);
    }
}

/// The body of `PATCH /api/clients`: the two lists of `clients.toml`, as `file` of
/// `GET /api/clients` gives them.
///
/// Its own component, as `BlockingPatch` is, so a list left out of the body has no `default`: it
/// stays as it is. The entries keep their components, `ClientsClient` and `ClientsGroup`, with the
/// `default` of each key: a list replaces the whole array, so a key that an entry leaves out does
/// take it.
pub(crate) struct ClientsPatch;

impl utoipa::PartialSchema for ClientsPatch {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::RefOr;
        use utoipa::openapi::schema::Schema;
        let mut file = <config::raw::Clients as utoipa::PartialSchema>::schema();
        if let RefOr::T(Schema::Object(object)) = &mut file {
            object.description = Some(String::from(
                "The body of `PATCH /api/clients`: the lists of `clients.toml` to change, as `file` \
                 of `GET /api/clients` gives them. A list that the body leaves out stays as it is. \
                 `client` and `group` take the whole list and replace every block of it, so a key \
                 that an entry leaves out takes its default: the comment lines above each block \
                 stay by place, and those inside a block are lost. A list equal to the one that \
                 runs changes nothing, and an empty list or `null` takes every block out. The two \
                 lists are checked together, so a group renamed goes in one body with the clients \
                 that name it.",
            ));
        }
        file
    }
}

impl utoipa::ToSchema for ClientsPatch {
    fn schemas(
        schemas: &mut Vec<(
            String,
            utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
        )>,
    ) {
        <config::raw::Clients as utoipa::ToSchema>::schemas(schemas);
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
            let rule = config::Node::RULES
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
        // One network of each family (11.05 task 18, review EN-A-004), in the read and the body.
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
    /// console reads, a body keeps the bounds alone, and neither waits for a restart (11.04 task
    /// 11, as console-lead agreed). Break: a rule of the settings that names no bound.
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
    /// 16 to 4096, 64 by default, in the read; a body keeps the words and the bounds alone. Both wait
    /// for a restart (11.04 task 19d, decision 785). Break: a default of `"memory"`, or a room that
    /// applies at once.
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
            assert_eq!(
                at(component, "telemetry_memory_mib", "minimum"),
                Some(json!(16)),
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
            Some(json!(64))
        );
        assert_eq!(at("NodePatch", "telemetry_storage", "default"), None);
        assert_eq!(at("NodePatch", "telemetry_memory_mib", "default"), None);
    }

    /// `update_check` and `update_prereleases` are booleans, off by default in the schema that the
    /// console reads, and neither waits for a restart (11.09 task 7). Break: a default of `true`,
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
    /// for a restart (11.04 task 12). Break: a default of `true`, or an `x-restart`.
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
    /// read and with no default in a body, and it waits for no restart (11.07 task 18). Break: a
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

    /// `http_help_page` is a boolean of `GET` and `PATCH /api/node`, `true` by default in the
    /// read and with no default in a body, and it waits for no restart (11.07 task 4, as
    /// console-lead agreed). Break: a default of `false` in the rules of `config`.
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

    /// `console_http3` is a boolean of `GET` and `PATCH /api/node`, `false` by default in the read
    /// and with no default in a body, and it waits for no restart (11.07 task 20). Break: a default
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
    /// not wait for a restart (11.04 task 13). Break: a default of `false`, or an `x-restart`.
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
    /// read and no default in a body, and waits for no restart (11.06 task 15). Break: a range of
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

    /// `rate_udp_queries_per_minute` of `GET` and `PATCH /api/server` holds 0 to 1000000, with no
    /// default in the read or in a body, because without it UDP takes `rate_queries_per_minute`.
    /// It waits for no restart, and its description says which transports each bar holds (11.06
    /// task 17). Breaks: a range of 1 to 1000000 in the rule of `config`; a commented line with a
    /// default in the default `server.toml`.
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
    /// in the read and with no default in a body, and it waits for no restart (11.05 task 13).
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
    /// body, and waits for no restart (11.06 task 16b, review RP-P-005). Break: no pattern in the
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
    fn components() -> [(&'static str, Vec<Rule>, bool); 17] {
        let zones = config::zone_defaults::RULES;
        let patch = [config::Server::RULES, &super::patch_zone_rules()].concat();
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
            ("Blocking", config::Blocking::RULES.to_vec(), true),
            ("BlockingSource", config::raw::Source::RULES.to_vec(), true),
            ("BlockingEntry", config::raw::Entry::RULES.to_vec(), true),
            ("BlockingRegex", config::raw::Regex::RULES.to_vec(), true),
            ("Clients", config::clients::RULES.to_vec(), true),
            ("ClientsClient", config::raw::Client::RULES.to_vec(), true),
            ("ClientsGroup", config::raw::Group::RULES.to_vec(), true),
            ("ClientsPatch", config::clients::RULES.to_vec(), false),
            (
                "ZoneTransfer",
                config::raw::ZoneTransfer::RULES.to_vec(),
                true,
            ),
            (
                "TransferAllow",
                config::raw::TransferAllow::RULES.to_vec(),
                true,
            ),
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

    /// The schema that the derive gives the type of `component`, before the modifier.
    fn derived(component: &str) -> Value {
        use utoipa::PartialSchema;
        let schema = match component {
            "Server" => config::raw::Server::schema(),
            "ZoneDefaults" => config::raw::ZoneDefaults::schema(),
            "Forward" => config::raw::Forward::schema(),
            "NegativeTrustAnchor" => config::raw::NegativeTrustAnchor::schema(),
            "Node" => config::raw::Node::schema(),
            "ServerPatch" => crate::routes::ServerPatch::schema(),
            "NodePatch" => NodePatch::schema(),
            "Blocking" => config::raw::Blocking::schema(),
            "BlockingSource" => config::raw::Source::schema(),
            "BlockingEntry" => config::raw::Entry::schema(),
            "BlockingRegex" => config::raw::Regex::schema(),
            "Clients" => config::raw::Clients::schema(),
            "ClientsClient" => config::raw::Client::schema(),
            "ClientsGroup" => config::raw::Group::schema(),
            "ClientsPatch" => ClientsPatch::schema(),
            "ZoneTransfer" => config::raw::ZoneTransfer::schema(),
            "TransferAllow" => config::raw::TransferAllow::schema(),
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
            // A key that the component requires never takes `null` (review A-ZR-002).
            for key in &held {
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
        assert!(held("Blocking").is_empty());
        assert_eq!(held("ClientsClient"), ["name"]);
        assert_eq!(held("ClientsGroup"), ["name", "sources"]);
        assert_eq!(held("TransferAllow"), ["from"]);
        assert!(held("Clients").is_empty());
    }

    /// The required keys of each entry of `clients.toml` are the ones the check refuses an entry
    /// without. The smallest client holds its name and one selector, which is any of the three
    /// lists, so no list is required alone. The smallest group holds its name and its sources.
    #[test]
    fn the_check_refuses_a_client_or_a_group_without_a_required_key() {
        let document = document();
        let check = |text: &str| {
            config::clients::from_text(text, std::path::Path::new("/etc/tadoru/clients.toml"))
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
            config::Blocking::from_text(text, std::path::Path::new("/etc/tadoru/blocking.toml"))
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

    /// `x-restart` is on exactly the eleven settings that `03-settings-forms.md` and task 19d of
    /// `11-console-parity/04-logs-and-stats.md` name, in the read of `node.toml` and in its body,
    /// and on no other property of any component.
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
        // A read gives `enabled` as a bool, and the schema says its default (decision 406).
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
    /// a restart (review PS-P-003). Break: put `enum` on the list, or a default in the body.
    #[test]
    fn the_settings_of_the_proxy_reach_the_schema() {
        let document = document();
        let words = json!(["blocklists", "acme", "updates", "forwarders"]);
        for component in ["Node", "NodePatch"] {
            let kinds = node(&document, component, "outbound_proxy_for");
            assert_eq!(kinds["items"]["enum"], words, "{component}");
            assert_eq!(kinds["uniqueItems"], json!(true), "{component}");
            assert_eq!(kinds["maxItems"], json!(4), "{component}");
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
}
