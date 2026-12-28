//! The rules of each setting, written into the schema of the files.
//!
//! `settings::rules` holds what `config` checks about each setting. This modifier writes it into the
//! document as keywords of JSON Schema 2020-12, so a form draws its limits, its closed choices and
//! its defaults from the schema rather than from a table of its own. It changes the document, not
//! the types, and the description of each setting stays its doc comment.

use serde_json::{Map, Value};
use settings::rules::{Applies, Limit, Rule};

mod blocking_read;
pub(crate) use blocking_read::{BlockingRead, GATE_DEFAULTS, without_gate_defaults};

/// Fills each property of the components of the files from its rule.
///
/// The reads, `Server`, `ZoneDefaults`, `Audit`, `Node`, `Forward`, `NegativeTrustAnchor`, `Blocking`,
/// `BlockingSource`, `BlockingEntry`, `BlockingRegex`, `Clients`, `ClientsClient`,
/// `ClientsGroup`, `ZoneTransfer`, `TransferAllow`, `SignIn` and `Oidc`, get the limits and `default`. The bodies, `ServerPatch`, `NodePatch`,
/// `BlockingPatch`, `ClientsPatch` and `SignInPatch`, get the limits alone: in a body, a key that is left out
/// means "leave it alone", not "the default". The entries of a list keep their defaults in a body
/// too, because a list replaces every block, so a key that an entry leaves out takes its default.
/// `NodePatch` takes `telemetry_memory_mib` from the least room that a change takes, and `Node`
/// from the least that a stored file holds.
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
            settings::raw::Server::from(&settings::Server::default()),
        );
        let node = defaults_of(
            "node.toml",
            settings::raw::Node::from(&settings::Node::default()),
        );
        let blocking = defaults_of(
            "blocking.toml",
            settings::raw::Blocking::from(&settings::Blocking::default()),
        );
        let sign_in = defaults_of(
            settings::sign_in::FILE,
            settings::raw::SignIn::from(&settings::sign_in::SignIn::default()),
        );
        let oidc = sign_in.get("oidc").cloned().unwrap_or_default();
        let sign_in_rules = settings::sign_in::RULES;
        let oidc_rules = settings::sign_in::OIDC_RULES;
        let zones = server.get("zones").cloned().unwrap_or_default();
        let audit = server.get("audit").cloned().unwrap_or_default();
        let zone_rules = settings::zone_defaults::RULES;
        let audit_rules = settings::audit::RULES;
        let patch_zone_rules = patch_zone_rules();
        let patch_node_rules = patch_node_rules();
        let client = settings::raw::Client::RULES;
        let group = settings::raw::Group::RULES;
        let tables: [(&str, &[&[Rule]], Defaults); 22] = [
            ("Server", &[settings::Server::RULES], Defaults::Code(server)),
            ("ZoneDefaults", &[zone_rules], Defaults::Code(zones)),
            ("Audit", &[audit_rules], Defaults::Code(audit)),
            ("Forward", &[settings::raw::Forward::RULES], Defaults::Rules),
            (
                "NegativeTrustAnchor",
                &[settings::raw::NegativeTrustAnchor::RULES],
                Defaults::Rules,
            ),
            ("Node", &[settings::Node::RULES], Defaults::Code(node)),
            (
                "ServerPatch",
                &[settings::Server::RULES, &patch_zone_rules, audit_rules],
                Defaults::None,
            ),
            (
                "ZoneTransfer",
                &[settings::raw::ZoneTransfer::RULES],
                Defaults::Rules,
            ),
            (
                "TransferAllow",
                &[settings::raw::TransferAllow::RULES],
                Defaults::Rules,
            ),
            ("NodePatch", &[&patch_node_rules], Defaults::None),
            (
                "BlockingPatch",
                &[settings::Blocking::RULES],
                Defaults::None,
            ),
            (
                "Blocking",
                &[settings::Blocking::RULES],
                Defaults::Code(blocking),
            ),
            (
                "BlockingSource",
                &[settings::raw::Source::RULES],
                Defaults::Rules,
            ),
            (
                "BlockingEntry",
                &[settings::raw::Entry::RULES],
                Defaults::Rules,
            ),
            (
                "BlockingRegex",
                &[settings::raw::Regex::RULES],
                Defaults::Rules,
            ),
            ("Clients", &[settings::clients::RULES], Defaults::None),
            ("ClientsClient", &[client], Defaults::Rules),
            ("ClientsGroup", &[group], Defaults::Rules),
            ("ClientsPatch", &[settings::clients::RULES], Defaults::None),
            ("SignIn", &[sign_in_rules], Defaults::Code(sign_in)),
            ("Oidc", &[oidc_rules], Defaults::Code(oidc)),
            ("SignInPatch", &[sign_in_rules, oidc_rules], Defaults::None),
        ];
        for (name, rules, defaults) in tables {
            let filled = fill_component(components, name, rules, &defaults);
            debug_assert!(filled > 0, "no property of {name} took a rule");
        }
        require_every_key(components, "Blocking");
        read_only(components, "GateDefaults");
    }
}

/// Every property of the component `name` joins its `required`: a read gives each key, with `null`
/// where no one value applies, so a client generated from the document reads each one with no check
/// for absence. The body of a patch is another component and stays as it is.
fn require_every_key(components: &mut utoipa::openapi::Components, name: &str) {
    let Some(schema) = components.schemas.get_mut(name) else {
        tracing::error!(component = name, "the document has no such component");
        return;
    };
    let mut written = match serde_json::to_value(&*schema) {
        Ok(written) => written,
        Err(error) => {
            tracing::error!(component = name, %error, "the schema did not serialize");
            return;
        }
    };
    let keys: Vec<Value> = match written.get("properties").and_then(Value::as_object) {
        Some(properties) => properties.keys().cloned().map(Value::from).collect(),
        None => {
            tracing::error!(component = name, "the schema has no properties");
            return;
        }
    };
    written["required"] = Value::Array(keys);
    match serde_json::from_value(written) {
        Ok(read) => *schema = read,
        Err(error) => {
            tracing::error!(component = name, %error, "the schema did not read back");
        }
    }
}

/// The component `name` marked `readOnly`: a body takes it and drops it, whatever its value.
fn read_only(components: &mut utoipa::openapi::Components, name: &str) {
    let Some(schema) = components.schemas.get_mut(name) else {
        tracing::error!(component = name, "the document has no such component");
        return;
    };
    let mut written = match serde_json::to_value(&*schema) {
        Ok(written) => written,
        Err(error) => {
            tracing::error!(component = name, %error, "the schema did not serialize");
            return;
        }
    };
    written["readOnly"] = Value::Bool(true);
    match serde_json::from_value(written) {
        Ok(read) => *schema = read,
        Err(error) => {
            tracing::error!(component = name, %error, "the schema did not read back");
        }
    }
}

/// The rules of the body of `PATCH /api/node`: those of `node.toml`, with the room of
/// `telemetry_memory_mib` that a change takes, which is more than a stored file may hold.
fn patch_node_rules() -> Vec<Rule> {
    settings::Node::RULES
        .iter()
        .map(
            |rule| match rule.setting == settings::Node::CHANGED_ROOM.setting {
                true => settings::Node::CHANGED_ROOM,
                false => *rule,
            },
        )
        .collect()
}

/// The rules of `[zones]` that the body of `PATCH /api/server` holds. The table of transfers,
/// `zones.transfer`, goes by the list that it holds, `zones.transfer.allow`, with the rule of
/// `allow` of the table, as the body names it.
fn patch_zone_rules() -> Vec<Rule> {
    let path = std::path::Path::new(settings::server::FILE);
    let mut rules: Vec<Rule> = settings::zone_defaults::RULES
        .iter()
        .filter(|rule| settings::rules::array_inside(path, rule.setting).is_none())
        .copied()
        .collect();
    rules.extend(
        settings::raw::ZoneTransfer::RULES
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
        // `ZoneDefaults`, `Audit` and `Oidc` hold the keys of their tables without the prefix, and
        // `ServerPatch` and `SignInPatch` hold them by their dotted names, as the rules do.
        let key = match name {
            "ZoneDefaults" => rule.setting.strip_prefix("zones.").unwrap_or(rule.setting),
            "Audit" => rule.setting.strip_prefix("audit.").unwrap_or(rule.setting),
            "Oidc" => rule.setting.strip_prefix("oidc.").unwrap_or(rule.setting),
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
    // generated from the document gets its plain kind.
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

/// The keywords of one limit. `AtLeast` replaces the 0 that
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
        let mut file = <settings::raw::Node as utoipa::PartialSchema>::schema();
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
        <settings::raw::Node as utoipa::ToSchema>::schemas(schemas);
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
        let mut file = <settings::raw::Blocking as utoipa::PartialSchema>::schema();
        if let RefOr::T(Schema::Object(object)) = &mut file {
            object.description = Some(String::from(
                "The body of `PATCH /api/blocking`: the settings of `blocking.toml` to change. A \
                 key that the body leaves out stays as it is, and a key sent as `null` goes back \
                 to its default. `source`, `block`, `allow` and `regex` take the whole list and \
                 replace every block of it: the comment lines above each block stay by place, \
                 and those inside a block are lost. A list equal to the one that runs changes \
                 nothing, and an empty list or `null` takes every block out. `gate_defaults` is \
                 the member of the read, which is read only: a body can hold it, as the read \
                 gives it, and the server drops it, whatever its value.",
            ));
            // Optional and read only, so a whole read sent back is a valid body, and the key is no
            // setting: `additionalProperties` stays `false` for every other key.
            object.properties.insert(
                String::from(GATE_DEFAULTS),
                RefOr::Ref(utoipa::openapi::Ref::from_schema_name("GateDefaults")),
            );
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
        <settings::raw::Blocking as utoipa::ToSchema>::schemas(schemas);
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
        let mut file = <settings::raw::Clients as utoipa::PartialSchema>::schema();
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
        <settings::raw::Clients as utoipa::ToSchema>::schemas(schemas);
    }
}

#[cfg(test)]
mod tests;
