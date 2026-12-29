//! The API reference page, rendered from the schema document.
//!
//! One route per section: what it does, which role it needs, every parameter with its
//! type and whether it is required, the request body, the answers, and a worked example.
//! The same information as `/api/openapi.json`, in the order a person reads.
//!
//! Rendered rather than written, because a written one drifts. The schema is generated
//! from the handlers' own types, so this is a second rendering of the same source and not
//! a second source. A test compares what this produces with `docs/server/api.md` and fails
//! when they differ, and `TADORU_WRITE_API_REFERENCE=1 cargo test -p api` writes the
//! file again.
//!
//! It goes in `docs/`, which is what somebody running this server reads. A doc comment cites no
//! design doc, and a test fails where the page names a design file or a decision.

use std::collections::BTreeMap;

use serde_json::Value;

/// Where the rendered page lives, from the workspace root.
pub const PAGE: &str = "docs/server/api.md";

/// The reference page for the schema this build serves.
pub fn page() -> String {
    use utoipa::OpenApi as _;

    // A document that cannot be serialized is a defect in the annotations. It answers
    // with a page holding nothing but the header, which the test that compares the page
    // then refuses, and the log says why. Silently rendering an empty page was the
    // version review objected to. Found by review.
    match serde_json::to_value(crate::routes::ApiDoc::openapi()) {
        Ok(document) => render(&document),
        Err(error) => {
            tracing::error!(%error, "the schema document this build derives is not serializable");
            String::from(HEADER)
        }
    }
}

/// The schema document this build serves, or null for one that does not serialize.
pub fn document() -> Value {
    use utoipa::OpenApi as _;

    serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap_or_default()
}

/// The words of the closed set `schema` of the document, or none where it has no such set.
pub fn words(schema: &str) -> &'static [String] {
    use utoipa::OpenApi as _;
    use utoipa::openapi::{RefOr, Schema};

    static SETS: std::sync::LazyLock<std::collections::BTreeMap<String, Vec<String>>> =
        std::sync::LazyLock::new(|| {
            let components = crate::routes::ApiDoc::openapi().components;
            let schemas = components.map(|components| components.schemas);
            schemas
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(name, schema)| match schema {
                    RefOr::T(Schema::Object(object)) => Some((name, object.enum_values?)),
                    _ => None,
                })
                .map(|(name, words)| {
                    let text = |word: &serde_json::Value| word.as_str().map(str::to_owned);
                    (name, words.iter().filter_map(text).collect())
                })
                .collect()
        });
    SETS.get(schema).map_or(&[], Vec::as_slice)
}

/// The order the groups appear in, which is the order somebody meets them.
const GROUPS: &[&str] = &[
    "health",
    "session",
    "sessions",
    "configuration",
    "clients",
    "zones",
    "revisions",
    "accounts",
    "tokens",
    "query log",
    "statistics",
    "cache",
    "DNS client",
];

/// The methods of one path, in the order a reader expects.
const METHODS: &[&str] = &["get", "post", "put", "patch", "delete"];

fn render(document: &Value) -> String {
    let mut out = String::new();
    out.push_str(HEADER);

    let paths = document.get("paths").and_then(Value::as_object);
    let mut grouped: BTreeMap<String, Vec<(String, String, &Value)>> = BTreeMap::new();
    if let Some(paths) = paths {
        for (path, methods) in paths {
            let Some(methods) = methods.as_object() else {
                continue;
            };
            for method in METHODS {
                let Some(operation) = methods.get(*method) else {
                    continue;
                };
                let group = operation
                    .get("tags")
                    .and_then(Value::as_array)
                    .and_then(|tags| tags.first())
                    .and_then(Value::as_str)
                    .unwrap_or("other")
                    .to_string();
                grouped.entry(group).or_default().push((
                    method.to_string(),
                    path.clone(),
                    operation,
                ));
            }
        }
    }

    // The listed groups first, in their order, then anything a later route adds under a
    // tag this list does not know. A new tag appears in the page rather than vanishing
    // from it.
    let mut order: Vec<String> = GROUPS
        .iter()
        .map(|group| (*group).to_string())
        .filter(|group| grouped.contains_key(group))
        .collect();
    for group in grouped.keys() {
        if !order.contains(group) {
            order.push(group.clone());
        }
    }

    for group in &order {
        out.push_str(&format!("\n## {}\n", title(group)));
        let mut routes = grouped.remove(group).unwrap_or_default();
        routes.sort_by(|left, right| left.1.cmp(&right.1).then(left.0.cmp(&right.0)));
        for (method, path, operation) in routes {
            out.push_str(&section(&method, &path, operation, document));
        }
    }
    out.push_str(&schemas(document));
    out
}

/// Every schema the routes name, with its fields.
///
/// The answer tables link here. A reader who has the shape of a body wants the fields of
/// it, and this is where they are rather than in each of the routes that answers with it.
fn schemas(document: &Value) -> String {
    let Some(schemas) = document
        .get("components")
        .and_then(|components| components.get("schemas"))
        .and_then(Value::as_object)
    else {
        return String::new();
    };
    let mut out = String::from("\n## Schemas\n");
    for (name, schema) in schemas {
        // The anchor is written out rather than left to the heading, because the
        // heading's own anchor is not unique across the page.
        out.push_str(&format!(
            "\n<a id=\"{}\"></a>\n\n### {name}\n\n",
            anchor(name)
        ));
        if let Some(described) = schema.get("description").and_then(Value::as_str) {
            out.push_str(&format!("{}\n\n", described.trim()));
        }
        if let Some(values) = schema.get("enum").and_then(Value::as_array) {
            let named: Vec<String> = values
                .iter()
                .filter_map(Value::as_str)
                .map(|value| format!("`{value}`"))
                .collect();
            out.push_str(&format!("One of {}.\n", named.join(", ")));
            continue;
        }
        let rows = field_rows(schema, document);
        if rows.is_empty() {
            // A union of shapes, such as the answers of one status, names each shape.
            match ["anyOf", "oneOf"]
                .iter()
                .any(|key| schema.get(*key).is_some())
            {
                true => out.push_str(&format!("One of {}.\n", kind_of(Some(schema)))),
                false => out.push_str("No fields.\n"),
            }
            continue;
        }
        out.push_str("| Field | Type | Required | Description |\n| --- | --- | --- | --- |\n");
        for row in rows {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                row[1], row[2], row[3], row[4]
            ));
        }
    }
    out
}

fn title(group: &str) -> String {
    let mut characters = group.chars();
    match characters.next() {
        Some(first) => first.to_uppercase().collect::<String>() + characters.as_str(),
        None => String::new(),
    }
}

/// Whether this route takes a session cookie and nothing else, which its own security
/// list says. A bearer token is refused there, so the example must not send one.
fn cookie_only(operation: &Value) -> bool {
    operation
        .get("security")
        .and_then(Value::as_array)
        .is_some_and(|list| {
            list.len() == 1
                && list
                    .first()
                    .and_then(Value::as_object)
                    .is_some_and(|only| only.contains_key("session"))
        })
}

/// Whether the example body of this route shows the password of the caller again. A bearer token is refused with it.
fn shows_proof(operation: &Value) -> bool {
    operation
        .get("requestBody")
        .and_then(|body| body.get("content"))
        .and_then(Value::as_object)
        .and_then(|content| content.values().next())
        .and_then(|held| held.get("example"))
        .is_some_and(|example| example.get("proof").is_some())
}

/// Whether a session alone calls this route with a proof in the header `Tadoru-Proof`. An API token is refused there.
fn takes_header_proof(method: &str, path: &str) -> bool {
    crate::guard::ROUTES.iter().any(|route| {
        route.session_alone
            && route.header_proof
            && route.path == path
            && route.method.as_str().eq_ignore_ascii_case(method)
    })
}

/// Whether this route answers without credentials, which its own security list says.
fn open(operation: &Value) -> bool {
    operation
        .get("security")
        .and_then(Value::as_array)
        .is_some_and(|list| list.is_empty())
}

fn section(method: &str, path: &str, operation: &Value, document: &Value) -> String {
    let mut out = String::new();
    out.push_str(&format!("\n### {} {path}\n\n", method.to_uppercase()));

    if let Some(summary) = operation.get("summary").and_then(Value::as_str) {
        out.push_str(&format!("{summary}\n\n"));
    }
    if let Some(description) = operation.get("description").and_then(Value::as_str) {
        out.push_str(&format!("{}\n\n", description.trim()));
    }

    out.push_str(&parameters(operation, document));
    out.push_str(&answers(operation));
    out.push_str(&example(method, path, operation));
    out
}

/// The path, query, header and body parameters, as one table.
fn parameters(operation: &Value, document: &Value) -> String {
    let mut rows: Vec<[String; 5]> = Vec::new();

    if let Some(list) = operation.get("parameters").and_then(Value::as_array) {
        for parameter in list {
            let name = parameter.get("name").and_then(Value::as_str).unwrap_or("");
            let inside = parameter.get("in").and_then(Value::as_str).unwrap_or("");
            let required = parameter
                .get("required")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            rows.push([
                inside.to_string(),
                format!("`{name}`"),
                kind_of(parameter.get("schema")),
                yes_or_no(required),
                one_line(parameter.get("description").and_then(Value::as_str)),
            ]);
        }
    }

    if let Some(body) = operation.get("requestBody") {
        let required = body
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(content) = body.get("content").and_then(Value::as_object) {
            for (media, held) in content {
                let described = body
                    .get("description")
                    .and_then(Value::as_str)
                    .or_else(|| held.get("description").and_then(Value::as_str));
                // The fields of the body, one row each, rather than one row saying
                // "an object". What a caller needs is which keys, of what type, and
                // which of them are required.
                let fields = held
                    .get("schema")
                    .and_then(|schema| schema.get("$ref"))
                    .and_then(Value::as_str)
                    .and_then(|reference| resolved(reference, document))
                    .map(|schema| field_rows(schema, document))
                    .unwrap_or_default();
                if fields.is_empty() {
                    rows.push([
                        String::from("body"),
                        format!("`{media}`"),
                        kind_of(held.get("schema")),
                        yes_or_no(required),
                        one_line(described),
                    ]);
                } else {
                    rows.extend(fields);
                }
            }
        }
    }

    if rows.is_empty() {
        return String::from("This takes no parameters and no body.\n");
    }
    let mut out = String::from("| In | Name | Type | Required | Description |\n");
    out.push_str("| --- | --- | --- | --- | --- |\n");
    for row in rows {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            row[0], row[1], row[2], row[3], row[4]
        ));
    }
    out
}

/// The answers, as one table, with the fields of the body that carries them.
fn answers(operation: &Value) -> String {
    let Some(responses) = operation.get("responses").and_then(Value::as_object) else {
        return String::new();
    };
    let mut out = String::from("\n| Answer | Body | Means |\n| --- | --- | --- |\n");
    for (code, response) in responses {
        let described = one_line(response.get("description").and_then(Value::as_str));
        let body = response
            .get("content")
            .and_then(Value::as_object)
            .and_then(|content| content.iter().next())
            .map(|(media, held)| format!("{} as `{media}`", kind_of(held.get("schema"))))
            .unwrap_or_else(|| String::from("none"));
        // The headers an answer carries, which a caller has to read to use one. The
        // entity tag on a read is the whole reason `If-Match` works. Found by review.
        let headers = response
            .get("headers")
            .and_then(Value::as_object)
            .map(|headers| {
                headers
                    .keys()
                    .map(|name| format!("`{name}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|named| !named.is_empty())
            .map(|named| format!(" Carries {named}."))
            .unwrap_or_default();
        let described = if headers.is_empty() {
            described
        } else {
            sentence(&described)
        };
        out.push_str(&format!("| {code} | {body} | {described}{headers} |\n"));
    }
    out
}

/// A worked call, and what it answers with.
fn example(method: &str, path: &str, operation: &Value) -> String {
    // The import of a key takes no credential, and its body is the key file. The call reads that file,
    // so the key stands in no argument and in no history of a shell.
    let takes_key_file = operation
        .get("operationId")
        .is_some_and(|id| id == "import_signing_key");
    let credential = if open(operation) || takes_key_file {
        String::new()
    } else if cookie_only(operation) && method == "get" {
        // A read needs no forgery token, and the read of the session is how a page gets it back.
        String::from(" -H \"cookie: $JAR\"")
    } else if takes_header_proof(method, path) {
        String::from(
            " -H \"cookie: $JAR\" -H \"x-csrf-token: $CSRF\" \\\n  -H \"Tadoru-Proof: $PROOF\"",
        )
    } else if cookie_only(operation) || shows_proof(operation) {
        String::from(" -H \"cookie: $JAR\" -H \"x-csrf-token: $CSRF\"")
    } else {
        String::from(" -H \"$A\"")
    };
    let request = operation
        .get("requestBody")
        .and_then(|body| body.get("content"))
        .and_then(Value::as_object)
        .and_then(|content| content.iter().next())
        .and_then(|(media, held)| held.get("example").map(|example| (media.clone(), example)));

    let mut curl = format!("curl -s --unix-socket $S{credential} \\\n");
    if method != "get" {
        curl = format!(
            "curl -s -X {} --unix-socket $S{credential} \\\n",
            method.to_uppercase()
        );
    }
    // A header that the route requires goes into the call, with its example where it has one, so
    // the call runs as it is shown. The credential above sends its own.
    for (name, value) in required_headers(operation) {
        curl.push_str(&format!("  -H '{name}: {value}' \\\n"));
    }
    if let Some((media, example)) = &request {
        curl.push_str(&format!("  -H 'content-type: {media}' \\\n"));
        let body = if media.starts_with("text/") {
            example.as_str().unwrap_or_default().to_string()
        } else {
            serde_json::to_string(example).unwrap_or_default()
        };
        if takes_key_file {
            curl.push_str("  --data-binary @key.pem \\\n");
        } else if media.starts_with("text/") {
            curl.push_str(&format!("  --data-binary $'{}' \\\n", escaped(&body)));
        } else {
            curl.push_str(&format!("  -d '{body}' \\\n"));
        }
    }
    // Quoted when there is a query string, because a shell reads `&` as "run this in the
    // background" and would send half the call.
    let asked = query(operation);
    if asked.is_empty() {
        curl.push_str(&format!("  http://localhost{}", shown(path, operation)));
    } else {
        curl.push_str(&format!(
            "  \"http://localhost{}{asked}\"",
            shown(path, operation)
        ));
    }

    let mut out = format!("\n```bash\n{curl}\n```\n");

    let answered = operation
        .get("responses")
        .and_then(Value::as_object)
        .and_then(|responses| {
            responses
                .iter()
                .filter(|(code, _)| code.starts_with('2'))
                .find_map(|(_, response)| {
                    response
                        .get("content")
                        .and_then(Value::as_object)
                        .and_then(|content| content.values().next())
                })
        });
    if let Some(example) = answered.and_then(|held| held.get("example")) {
        let shown = serde_json::to_string_pretty(example).unwrap_or_default();
        out.push_str(&format!("\n```json\n{shown}\n```\n"));
    }
    // An answer with more than one example shows each, after what it stands for.
    let named = answered
        .and_then(|held| held.get("examples"))
        .and_then(Value::as_object);
    for named in named.into_iter().flat_map(|named| named.values()) {
        if let Some(summary) = named.get("summary").and_then(Value::as_str) {
            out.push_str(&format!("\n{summary}:\n"));
        }
        let shown = serde_json::to_string_pretty(named.get("value").unwrap_or(&Value::Null))
            .unwrap_or_default();
        out.push_str(&format!("\n```json\n{shown}\n```\n"));
    }
    out
}

/// The headers that the credential of a call sends: `$A`, or the cookie and its forgery token.
const CREDENTIAL_HEADERS: [&str; 3] = ["authorization", "cookie", "x-csrf-token"];

/// Each header parameter that `operation` requires, with its example, or `<name>` where it has
/// none. The headers of a credential are left out, because the call sends them as its
/// credential.
fn required_headers(operation: &Value) -> Vec<(String, String)> {
    let Some(list) = operation.get("parameters").and_then(Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .filter(|parameter| parameter.get("in").and_then(Value::as_str) == Some("header"))
        .filter(|parameter| parameter.get("required").and_then(Value::as_bool) == Some(true))
        .filter_map(|parameter| {
            let name = parameter.get("name").and_then(Value::as_str)?;
            if CREDENTIAL_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
                return None;
            }
            let value = parameter
                .get("example")
                .and_then(Value::as_str)
                .map_or_else(|| format!("<{name}>"), String::from);
            Some((name.to_owned(), value))
        })
        .collect()
}

/// The query string an example uses, from the examples the parameters carry.
///
/// Quoted, because a shell reads `&` as "run this in the background".
fn query(operation: &Value) -> String {
    let Some(parameters) = operation.get("parameters").and_then(Value::as_array) else {
        return String::new();
    };
    let pairs: Vec<String> = parameters
        .iter()
        .filter(|parameter| parameter.get("in").and_then(Value::as_str) == Some("query"))
        .filter_map(|parameter| {
            let name = parameter.get("name")?.as_str()?;
            // The example sits beside the schema, not inside it.
            let example = parameter.get("example").or_else(|| {
                parameter
                    .get("schema")
                    .and_then(|schema| schema.get("example"))
            })?;
            let shown = match example {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            Some(format!("{name}={shown}"))
        })
        .collect();
    if pairs.is_empty() {
        return String::new();
    }
    format!("?{}", pairs.join("&"))
}

/// The path with its parameters filled in, so the example can be run.
///
/// From the examples the path parameters carry, so a route that adds one does not need
/// this function changed. A parameter with no example keeps its braces, which is visible
/// in the page rather than silent. Found by review.
fn shown(path: &str, operation: &Value) -> String {
    let Some(parameters) = operation.get("parameters").and_then(Value::as_array) else {
        return path.to_string();
    };
    let mut filled = path.to_string();
    for parameter in parameters {
        if parameter.get("in").and_then(Value::as_str) != Some("path") {
            continue;
        }
        let Some(name) = parameter.get("name").and_then(Value::as_str) else {
            continue;
        };
        let example = parameter.get("example").or_else(|| {
            parameter
                .get("schema")
                .and_then(|schema| schema.get("example"))
        });
        let Some(example) = example else { continue };
        let shown = match example {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        filled = filled.replace(&format!("{{{name}}}"), &shown);
    }
    filled
}

/// The properties of `schema` and the names that it requires, with those of each part of an
/// `allOf` and of each schema of `document` that a part names by reference, as a flattened field
/// of serde writes them. A reference into nothing gives nothing.
fn properties_of<'a>(
    schema: &'a Value,
    document: &'a Value,
    depth: usize,
) -> (Vec<(&'a String, &'a Value)>, Vec<&'a str>) {
    let mut properties = Vec::new();
    let mut needed = Vec::new();
    if depth > 8 {
        return (properties, needed);
    }
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        let named = reference.rsplit('/').next().unwrap_or(reference);
        if let Some(target) = document
            .get("components")
            .and_then(|components| components.get("schemas"))
            .and_then(|schemas| schemas.get(named))
        {
            return properties_of(target, document, depth + 1);
        }
        return (properties, needed);
    }
    for part in schema
        .get("allOf")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (more, more_needed) = properties_of(part, document, depth + 1);
        properties.extend(more);
        needed.extend(more_needed);
    }
    if let Some(own) = schema.get("properties").and_then(Value::as_object) {
        properties.extend(own.iter());
    }
    needed.extend(
        schema
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str),
    );
    (properties, needed)
}

/// One row per property of a schema, for a request body, through its `allOf` parts.
fn field_rows(schema: &Value, document: &Value) -> Vec<[String; 5]> {
    let (properties, needed) = properties_of(schema, document, 0);
    properties
        .into_iter()
        .map(|(name, property)| {
            let required = needed.contains(&name.as_str());
            [
                String::from("body"),
                format!("`{name}`"),
                kind_of_field(property, required),
                yes_or_no(required),
                one_line(described(property)),
            ]
        })
        .collect()
}

/// The kind of a property of a schema. A required property that can be `null` says so, because the
/// answer always holds it and `null` is one of its values. An optional one is its kind alone,
/// because the required column already says that it can be left out.
fn kind_of_field(property: &Value, required: bool) -> String {
    let kind = kind_of(Some(property));
    match required && nullable(property) {
        true => format!("{kind} or `null`"),
        false => kind,
    }
}

/// Whether `schema` takes `null`, in either form that utoipa writes: a `type` list that holds
/// `null`, or a `oneOf` with a branch of type `null`.
pub(crate) fn nullable(schema: &Value) -> bool {
    let typed = schema
        .get("type")
        .and_then(Value::as_array)
        .is_some_and(|types| types.iter().any(|named| named == "null"));
    let branch = schema
        .get("oneOf")
        .and_then(Value::as_array)
        .is_some_and(|branches| branches.iter().any(|branch| branch["type"] == "null"));
    typed || branch
}

/// The description of a property. Where the property is a `oneOf` of `null` and a reference, the
/// derive writes the description beside the reference.
fn described(property: &Value) -> Option<&str> {
    property
        .get("description")
        .or_else(|| {
            // The branch that `kind_of` reads, so the type and the description come from one.
            property
                .get("oneOf")?
                .as_array()?
                .iter()
                .find(|branch| branch.get("type").and_then(Value::as_str) != Some("null"))?
                .get("description")
        })
        .and_then(Value::as_str)
}

/// The schema a reference names, out of the document's own components.
fn resolved<'a>(reference: &str, document: &'a Value) -> Option<&'a Value> {
    let name = reference.rsplit('/').next()?;
    document
        .get("components")?
        .get("schemas")?
        .get(name)
        .filter(|schema| schema.get("properties").is_some())
}

/// A schema, as the word a reader wants.
fn kind_of(schema: Option<&Value>) -> String {
    let Some(schema) = schema else {
        return String::from("—");
    };
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        let name = reference.rsplit('/').next().unwrap_or(reference);
        return format!("[`{name}`](#{})", anchor(name));
    }
    if let Some(items) = schema.get("items") {
        return format!("array of {}", kind_of(Some(items)));
    }
    // `Option<T>` becomes a `oneOf` of T and `null`. What a reader wants is T, and the required
    // column already says whether it can be left out. Found by review. A `oneOf` of more than one
    // real branch is each of them, as `anyOf` is.
    if let Some(one_of) = schema.get("oneOf").and_then(Value::as_array) {
        let real: Vec<String> = one_of
            .iter()
            .filter(|branch| branch.get("type").and_then(Value::as_str) != Some("null"))
            .map(|branch| kind_of(Some(branch)))
            .collect();
        if !real.is_empty() {
            return real.join(" or ");
        }
    }
    // `anyOf` is one answer of several shapes, such as the whole report of `/api/health` or
    // `Liveness` alone, so the reader gets each of them.
    if let Some(any_of) = schema.get("anyOf").and_then(Value::as_array) {
        return any_of
            .iter()
            .map(|branch| kind_of(Some(branch)))
            .collect::<Vec<_>>()
            .join(" or ");
    }
    match schema.get("type") {
        Some(Value::String(named)) => named.clone(),
        Some(Value::Array(named)) => named
            .iter()
            .filter_map(Value::as_str)
            .filter(|name| *name != "null")
            .collect::<Vec<_>>()
            .join(" or "),
        _ => String::from("object"),
    }
}

/// Where a schema sits in the appendix.
///
/// Prefixed, because a schema and a group of routes can carry one name. `Health` is
/// both, and a plain `#health` sent a reader to the routes rather than to the fields.
/// Found by review.
fn anchor(name: &str) -> String {
    format!("schema-{}", name.to_lowercase())
}

/// The text with a full stop, so another sentence can follow it.
fn sentence(text: &str) -> String {
    let trimmed = text.trim_end();
    if trimmed.is_empty() || trimmed.ends_with(['.', '!', '?', ':']) {
        return trimmed.to_string();
    }
    format!("{trimmed}.")
}

fn yes_or_no(required: bool) -> String {
    String::from(if required { "yes" } else { "no" })
}

/// A description on one line, because it goes in a table cell.
fn one_line(text: Option<&str>) -> String {
    text.unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('|', "\\|")
}

/// A text body, as one shell-quoted line.
fn escaped(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\n', "\\n")
}

/// What the page says before the routes.
const HEADER: &str = r#"<!--
Generated from the schema document. Do not edit this file by hand.

`cargo test -p api` fails on a page that is out of date, and
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference` writes it again. What each
route means comes from the handlers' own doc comments and types in
`crates/api/src/routes.rs` and the files of `crates/api/src/routes/`, so a change to the
API changes this page.

A markdown formatter counts as editing it. The test compares bytes, so a formatter that
pads the tables fails the build. `.prettierignore` names this file.
-->

# API Reference

Every route, with the role it needs, its parameters, its answers, and a call you can
run.

This page is rendered from the server's own route definitions, so an answer here is an
answer this build gives.

Every answer carries `Cache-Control: no-store`, so no browser or proxy keeps one. Every answer
also carries `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and
`Cross-Origin-Resource-Policy: same-origin`.

## Getting in

The API listens on a Unix domain socket. `api_listen` adds addresses with TLS, for a script
on another host, and [Console and remote API](console.md) says how. Every example below
uses `$S` for that socket and one credential. This sequence makes both, on a server with
no accounts in it:

```bash
S=./data/run/api.sock                       # --runtime-dir, plus api.sock

# The first administrator, from the one-time token a first start writes.
TOKEN=$(cat ./data/state/setup-token)
curl -s -X POST --unix-socket $S -H 'content-type: application/json' \
  -d "{\"token\":\"$TOKEN\",\"user\":\"alice\",\"password\":\"a long enough passphrase\"}" \
  http://localhost/api/setup

# Log in. The cookie comes back in a header, and the forgery token in the body.
BODY=$(curl -s -D headers.txt -X POST --unix-socket $S \
  -H 'content-type: application/json' \
  -d '{"user":"alice","password":"a long enough passphrase"}' \
  http://localhost/api/session)
JAR=$(grep -i '^set-cookie:' headers.txt | sed 's/^[Ss]et-[Cc]ookie: //' | cut -d';' -f1)
CSRF=$(printf '%s' "$BODY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf"])')

# A token for everything after this. It needs the password again, and it is shown once,
# so keep it now.
TOK=$(curl -s -X POST --unix-socket $S \
  -H "cookie: $JAR" -H "x-csrf-token: $CSRF" -H 'content-type: application/json' \
  -d '{"label":"a dashboard","proof":{"password":"a long enough passphrase"}}' \
  http://localhost/api/tokens \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
A="authorization: Bearer $TOK"

# The password again, for a change that takes it in a header.
PROOF=$(printf '%s' '{"password":"a long enough passphrase"}' | base64 | tr '+/' '-_' | tr -d '=\n')
```

A program sends `$A`. A browser sends the cookie, and then every change also needs the
`x-csrf-token` header: a browser sends a cookie whether or not the page meant to. A call with
`proof` in its body or with `$PROOF` in a header needs the session too, because a token is refused with it.

Five routes answer without credentials: `GET /api/health`, `GET /api/openapi.json`,
`GET /api/setup`, `POST /api/setup` and `POST /api/session`. Everything else answers 401
without one.

One credential is not a header. A caller on the management socket whose user is the one the
server runs as, or root, is accepted as an operator for the configuration routes, the
revision routes, the blocking routes, the cache routes and the zone routes. That is what `tadoru config apply` and
`tadoru blocklist status` use, and it is why those commands need no token. Every other
route still wants a header or a cookie.

A change that can make somebody an administrator, or that lets you log in as another account, needs the current
password of your own account again, as `"proof": {"password": "..."}` in the body, and so does a new token. With a
session and no `proof` the answer is 403 `proof-needed`, with `setting` set to `proof`. An API token gets the same
type with no `setting`, and other words, because no password helps it: log in and use the session. A wrong password is
401 with `setting` set to `proof`, and the session goes on. A proof that comes is always checked and used, also where
the change does not need it. The first password of a new account always needs the proof, whatever the role is.

A change of `console_url` or of the settings of the sign-in, and a rollback that changes `sign-in.toml` or
`console_url`, take the same object in the header `Tadoru-Proof`, as base64url with no padding. Only `PATCH /api/node`,
`PUT /api/node`, `PATCH /api/sign-in-settings` and the rollback take the header. Each other route answers 422 `proof-not-taken`.
[Accounts](accounts.md#your-password-again) has the list of these changes.

Every failure is a problem document (RFC 9457), as `application/problem+json`. That
includes a body this server cannot read: one that is not JSON, one whose JSON a route
cannot use, a missing content type, and a `PUT` body that is not text. A failure about a
file also names the setting and the line.

A change of the configuration can answer `409` with `not-settled`: an earlier change of signed
zones has not settled, and `detail` names its command. Nothing was recorded, so send the same
change again, with the same `Idempotency-Key`.

It can also answer `409` with `signing-busy`: the change needs new signatures, and other changes
moved the zone or took the place each time that the server made them. Nothing was recorded here
either, so send the same change again. A dry run of such a change can answer it too, and so can
the thaw of a signed zone. A freeze of a zone answers it while the server makes the signatures of another
change of the zone.

The rights of an account last 20 seconds for one change (`out-of-time`). Where the
signatures of a very large zone take longer, thaw the zone on the server with `tadoru zone thaw`
and no credential: the management socket has no such limit.

A body past the limit of its route is a problem document too, `body-too-large`, which the
guard gives before any handler. The limit is 16 MiB for the import of a zone and smaller for
every other route. One answer is the framework's own, with a bare status and no problem
document: a request that outlives the timeout. It reaches no handler.

Two kinds of example need a value of yours before they answer as printed. A path
parameter carries a value of the shape a real one has, and it names nothing on your
server. The setup body carries a token of the right shape rather than yours. Yours is
in the state root, and the block above reads it. Every other example runs as it is.

A read of a file of settings, such as `GET /api/server` or `GET /api/blocking`, answers
every field, with `null` where no one value applies. In every other answer, a field a schema
marks as not required is a field the answer leaves out rather than sends as null.

The schema of a setting in `/api/openapi.json` also carries the checks of the server:
`minimum`, `maximum`, `enum`, `minLength`, `maxLength`, `pattern`, `minItems` and `maxItems`.
A value outside them is refused. On a read, `default` is the value the server uses for a key
the file leaves out. A body has no `default`, because a key that a body leaves out stays as it
is. `x-restart: true` marks a setting some changes of which wait for the next start, and its
description says which. `x-max-bytes` counts bytes, where `maxLength` counts characters.
"#;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The example of the import of a key sends the file of the key with no credential. Break: it has
    /// the token, which the route refuses, or the key is an argument of the command.
    #[test]
    fn the_example_of_the_key_import_reads_the_key_from_its_file() {
        let page = page();
        let (_, section) = page
            .split_once("\n### POST /api/zones/{id}/signing/keys/import\n")
            .expect("the section of the route");
        let example = section.split("```").nth(1).expect("the call");
        assert!(!example.contains("$A"), "{example}");
        assert!(!example.contains(" -d "), "{example}");
        assert!(example.contains("--data-binary @key.pem"), "{example}");
    }

    /// The page in `docs/server/` is what this build renders.
    ///
    /// The schema is generated from the handlers, and this page is generated from the
    /// schema, so a route that changes without the page changing is a page that lies.
    /// Set `TADORU_WRITE_API_REFERENCE=1` to write it again.
    #[test]
    fn the_reference_page_is_the_one_this_build_renders() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("the workspace root is two directories up")
            .to_path_buf();
        let path = root.join(PAGE);
        let rendered = page();

        // The value has to be `1`, which is what the message and the header tell
        // somebody to set. Any value at all used to mean write, so
        // `TADORU_WRITE_API_REFERENCE=0` overwrote the page. Found by review.
        if std::env::var("TADORU_WRITE_API_REFERENCE").as_deref() == Ok("1") {
            // A page that lost the routes is a page the schema could not be read for.
            // Writing it would replace a good page with a header. Found by review.
            assert!(
                rendered.contains("\n### GET /api/health"),
                "this build renders a page with no routes in it, so it was not written"
            );
            std::fs::write(&path, &rendered).expect("the page could be written");
            return;
        }

        let held = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            held, rendered,
            "{} is not what this build renders. Run: \
             TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference",
            PAGE
        );
    }

    /// The page names no design file and no decision.
    ///
    /// `docs/` never points into the design docs, and a doc comment of a route or a type is a line
    /// of the page. The fix is to reword that doc comment.
    #[test]
    fn the_page_names_no_design_file() {
        let rendered = page();
        // The name of the repository of the design tree, written in two parts, as below.
        let design = concat!("tadoru-", "docs");
        assert!(
            !rendered.contains(design),
            "the page points into the design tree: {}",
            around(&rendered, design)
        );
        // The pages of the manual are in `docs/` and hold no number. A folder of the design tree
        // starts with one.
        for (at, _) in rendered.match_indices("docs/") {
            assert!(
                !rendered[at + "docs/".len()..].starts_with(|c: char| c.is_ascii_digit()),
                "the page points into the design tree: {}",
                around(&rendered[at..], "docs/")
            );
        }
        // The three letters of a decision record, written in two parts: the maintainer wants no
        // file of the code to hold them, this one included.
        let record = concat!("A", "DR");
        assert!(
            !rendered.contains(record),
            "the page cites a decision: {}",
            around(&rendered, record)
        );

        // A numbered design file with no path in front of it is a pointer too, and
        // neither check above sees one. Found by review.
        let named = rendered.split_whitespace().find(|word| {
            let bare = word.trim_matches(|character: char| {
                !character.is_ascii_alphanumeric() && character != '-' && character != '.'
            });
            feature_file(bare)
        });
        assert!(
            named.is_none(),
            "the page names a design file: {}",
            named.unwrap_or_default()
        );
        // A page with routes, so the checks above read something.
        assert!(rendered.contains("\n### GET /api/health"));
    }

    /// Whether `name` has the form of a numbered design file: two digits, a hyphen, small words
    /// and digits joined by single hyphens, then `.md`.
    fn feature_file(name: &str) -> bool {
        let Some(stem) = name.strip_suffix(".md") else {
            return false;
        };
        let mut pieces = stem.split('-');
        let numbered = pieces.next().is_some_and(|number| {
            number.len() == 2 && number.chars().all(|digit| digit.is_ascii_digit())
        });
        let mut words = 0;
        for piece in pieces {
            if piece.is_empty()
                || !piece
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
            {
                return false;
            }
            words += 1;
        }
        numbered && words > 0
    }

    /// No line of the page starts with punctuation that belongs to the line above it.
    ///
    /// A doc comment wrapped as "a value\n. This clears" leaves a period alone on its own line. The
    /// answer is to reword the comment, and this test says which comment. Found by review of a page
    /// that shipped one.
    #[test]
    fn no_line_of_the_page_starts_with_a_stranded_mark() {
        let rendered = page();
        let mut fenced = false;
        for (number, line) in rendered.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                fenced = !fenced;
                continue;
            }
            if fenced {
                continue;
            }
            assert!(
                !trimmed.starts_with(['.', ',', ';', ':', '!', '?']),
                "line {} begins with a mark that belongs to the line above it: {line}",
                number + 1
            );
        }
    }

    /// The words around the first `needle`, so a failure here is findable.
    fn around(page: &str, needle: &str) -> String {
        let at = page.find(needle).unwrap_or_default();
        let from = at.saturating_sub(80);
        page[from..(at + needle.len() + 20).min(page.len())].to_string()
    }

    /// A schema and a group of routes can carry one name, so the anchors differ.
    #[test]
    fn a_schema_anchor_is_not_a_group_anchor() {
        let rendered = page();
        assert!(rendered.contains("<a id=\"schema-health\"></a>"));
        assert!(rendered.contains("[`Health`](#schema-health)"));
        assert!(
            rendered.contains("\n## Health\n"),
            "the group heading this anchor has to differ from is gone"
        );

        // Every anchor the appendix writes, and no two the same.
        let mut anchors: Vec<&str> = rendered
            .split("<a id=\"")
            .skip(1)
            .filter_map(|piece| piece.split('"').next())
            .collect();
        let written = anchors.len();
        anchors.sort_unstable();
        anchors.dedup();
        assert_eq!(written, anchors.len(), "two schemas share an anchor");
        assert!(written > 1, "the appendix wrote no anchors");
    }

    /// No schema of the document that holds fields, its own or through an `allOf` part, reads as
    /// "No fields." in the page: a field that serde flattens, such as the problem of
    /// `CatalogMoved` and the settings of `ProfileRow`, is listed with the others. Break: the parts
    /// of an `allOf` left out of the rows.
    #[test]
    fn no_schema_with_fields_reads_as_no_fields() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let page = schemas(&document);
        let schemas = document["components"]["schemas"].as_object().unwrap();
        for (name, schema) in schemas {
            let held = schema.get("properties").is_some() || schema.get("allOf").is_some();
            if !held {
                continue;
            }
            let start = page
                .find(&format!("\n### {name}\n"))
                .unwrap_or_else(|| panic!("no section {name}"));
            let section = &page[start + 1..];
            let section = &section[..section[4..]
                .find("\n### ")
                .map_or(section.len(), |at| at + 4)];
            assert!(!section.contains("No fields."), "{name}:\n{section}");
        }
        for (name, field) in [
            ("CatalogMoved", "`held`"),
            ("CatalogMoved", "`detail`"),
            ("ProfileRow", "`take`"),
            ("ProfileRow", "`min_refresh`"),
        ] {
            // A schema that a later commit adds is checked from that commit on.
            if !schemas.contains_key(name) {
                continue;
            }
            let start = page.find(&format!("\n### {name}\n")).unwrap();
            let section = &page[start + 1..];
            let section = &section[..section[4..]
                .find("\n### ")
                .map_or(section.len(), |at| at + 4)];
            assert!(section.contains(field), "{name} lacks {field}:\n{section}");
        }
    }

    /// The call of each route holds each header that the route requires, so a call runs as the page
    /// shows it.
    #[test]
    fn the_call_of_a_route_sends_the_headers_it_requires() {
        use utoipa::OpenApi as _;

        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let mut counted = 0;
        for (path, methods) in document["paths"].as_object().unwrap() {
            for (method, operation) in methods.as_object().unwrap() {
                let call = example(method, path, operation);
                for (name, value) in required_headers(operation) {
                    let sent = format!("-H '{name}: {value}'");
                    assert!(call.contains(&sent), "{method} {path}: {sent} in {call}");
                    counted += 1;
                }
            }
        }
        assert!(counted > 0, "a route requires a header");
        let call = example(
            "post",
            "/api/zones/{id}/records",
            &document["paths"]["/api/zones/{id}/records"]["post"],
        );
        assert!(call.contains("-H 'idempotency-key: add-www-1'"), "{call}");
        assert!(call.contains("-d '{\"add\":"), "{call}");
    }

    /// A call that shows the password of the caller again sends the session and its forgery token, because a token is
    /// refused with it. The same holds for a route that a session alone calls with a proof in the header. Break: take
    /// the credential from the security list alone.
    #[test]
    fn a_call_with_a_proof_sends_the_session() {
        let page = page();
        let mut seen = 0;
        for call in page.split("```bash\n").skip(1) {
            let call = call.split("```").next().unwrap();
            for one in call.split("curl ").filter(|one| one.contains("\"proof\"")) {
                assert!(!one.contains("$A"), "{one}");
                assert!(one.contains("-H \"cookie: $JAR\""), "{one}");
                assert!(one.contains("-H \"x-csrf-token: $CSRF\""), "{one}");
                seen += 1;
            }
        }
        assert_eq!(seen, 10, "the calls of the page with a proof");
        let rows = crate::guard::ROUTES.iter();
        let rows: Vec<_> = rows
            .filter(|route| route.session_alone && route.header_proof)
            .collect();
        assert!(!rows.is_empty(), "a route takes a proof in the header");
        for route in rows {
            let start = format!("curl -s -X {} ", route.method);
            let end = format!("http://localhost{}\n", route.path);
            let call = page.split("```bash\n").skip(1).find_map(|call| {
                let call = call.split("```").next()?;
                (call.starts_with(&start) && call.ends_with(&end)).then_some(call)
            });
            let call = call.expect("a call of the route");
            assert!(!call.contains("$A"), "{call}");
            for header in [
                "cookie: $JAR",
                "x-csrf-token: $CSRF",
                "Tadoru-Proof: $PROOF",
            ] {
                assert!(call.contains(&format!("-H \"{header}\"")), "{call}");
            }
        }
    }

    /// A required header with no example is shown by its name in angle brackets, a header that
    /// is not required is not sent, and a header of the credential is not sent twice.
    #[test]
    fn a_required_header_without_an_example_is_named() {
        let operation = serde_json::json!({"parameters": [
            {"name": "x-wanted", "in": "header", "required": true},
            {"name": "Cookie", "in": "header", "required": true},
            {"name": "x-maybe", "in": "header", "required": false, "example": "no"},
            {"name": "id", "in": "path", "required": true, "example": "z"},
        ]});
        assert_eq!(
            required_headers(&operation),
            vec![(String::from("x-wanted"), String::from("<x-wanted>"))]
        );
    }

    /// A `oneOf` is each of its real branches, and an `Option<T>`, a `oneOf` of null and T, is T
    /// alone.
    #[test]
    fn a_one_of_is_each_of_its_kinds() {
        let two = serde_json::json!({"oneOf": [{"type": "object"}, {"type": "string", "enum": ["pending"]}]});
        assert_eq!(kind_of(Some(&two)), "object or string");
        let optional = serde_json::json!({"oneOf": [{"type": "null"}, {"type": "string"}]});
        assert_eq!(kind_of(Some(&optional)), "string");
    }

    /// A required property that can be `null` says so, in both forms of a nullable schema. An
    /// optional one, and a required one that is never `null`, are their kind alone.
    #[test]
    fn a_required_field_that_can_be_null_says_so() {
        let typed = serde_json::json!({"type": ["array", "null"], "items": {"type": "string"}});
        assert_eq!(kind_of_field(&typed, true), "array of string or `null`");
        let branch = serde_json::json!({"oneOf": [{"type": "null"}, {"$ref": "#/components/schemas/TransferRow"}]});
        assert_eq!(
            kind_of_field(&branch, true),
            "[`TransferRow`](#schema-transferrow) or `null`"
        );
        let optional = serde_json::json!({"oneOf": [{"type": "null"}, {"type": "string"}]});
        assert_eq!(kind_of_field(&optional, false), "string");
        assert_eq!(kind_of_field(&typed, false), "array of string");
        let plain = serde_json::json!({"type": "string"});
        assert_eq!(kind_of_field(&plain, true), "string");
    }

    /// Every route in the schema has a section, and every section names a real route.
    #[test]
    fn every_route_is_in_the_page() {
        use utoipa::OpenApi as _;

        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let rendered = page();
        let paths = document["paths"].as_object().unwrap();
        let mut counted = 0;
        for (path, methods) in paths {
            for (method, _) in methods.as_object().unwrap() {
                let heading = format!("### {} {path}", method.to_uppercase());
                assert!(rendered.contains(&heading), "{heading} is not in the page");
                counted += 1;
            }
        }
        // The route sections only: the schema appendix uses the same heading level, and
        // a section there names a type rather than a route.
        let routes = rendered
            .split("\n## Schemas\n")
            .next()
            .unwrap_or_default()
            .matches("\n### ")
            .count();
        assert_eq!(
            routes, counted,
            "the page has a section for something the schema does not serve"
        );
    }

    /// The schemas of the plain numbers that a typed field states: unsigned or signed, and with
    /// `null` where the field may be absent.
    const UNSIGNED: &str = r#"{"format":"int64","minimum":0,"type":"integer"}"#;
    const MAYBE_UNSIGNED: &str = r#"{"format":"int64","minimum":0,"type":["integer","null"]}"#;
    const SIGNED: &str = r#"{"format":"int64","type":"integer"}"#;
    const MAYBE_SIGNED: &str = r#"{"format":"int64","type":["integer","null"]}"#;

    /// Each field that holds a typed revision or time states the schema of the plain number it
    /// was: the same type, the same `minimum`, and `null` only where the field may be absent.
    /// The literals are the schemas of the document before the fields were typed, so a
    /// `value_type` of another number, or one that lost its `Option`, fails here.
    const TYPED_FIELDS: &[(&str, &str, &str)] = &[
        ("Health", "revision", UNSIGNED),
        ("Failure", "revision", UNSIGNED),
        ("Revision", "revision", UNSIGNED),
        ("Applied", "revision", UNSIGNED),
        ("Difference", "revision", UNSIGNED),
        ("CheckedChange", "revision", MAYBE_UNSIGNED),
        ("ListImported", "revision", UNSIGNED),
        ("ListUploaded", "revision", UNSIGNED),
        ("Checkpointed", "revision", UNSIGNED),
        ("Thawed", "revision", UNSIGNED),
        ("Problem", "current_revision", MAYBE_UNSIGNED),
        ("Info", "started_at", SIGNED),
        ("Update", "checked_at", MAYBE_SIGNED),
        ("Update", "good_at", MAYBE_SIGNED),
        ("ZoneExpiryRow", "next_at", MAYBE_SIGNED),
        ("ZoneExpiryRow", "retry_at", SIGNED),
        ("ExpiryHealth", "checked_at", SIGNED),
        ("ExpiryZoneHealth", "retry_at", SIGNED),
        ("ZoneSigning", "signatures_end", SIGNED),
        ("RenewalRow", "due_at", SIGNED),
        ("NodeSecretEntry", "changed_at", MAYBE_SIGNED),
        ("ListedEntry", "changed_at", MAYBE_SIGNED),
        ("ZoneClockResumed", "resumed_at", UNSIGNED),
        ("Frozen", "since", UNSIGNED),
        ("ZoneRow", "frozen_since", MAYBE_UNSIGNED),
        ("AnameRow", "succeeded", UNSIGNED),
        ("AnameRow", "checked", UNSIGNED),
        ("StubRow", "refreshed", UNSIGNED),
        ("RecordLine", "modified_at", UNSIGNED),
        ("RecordLine", "refreshed_at", UNSIGNED),
        ("RecordLine", "expires_at", UNSIGNED),
        ("CertificateHealth", "expires_at", MAYBE_UNSIGNED),
        ("ClockHealth", "now", UNSIGNED),
        ("ClockHealth", "floor", UNSIGNED),
        ("AnchorsHealth", "last_success", MAYBE_UNSIGNED),
        ("AnchorsHealth", "stale_at", UNSIGNED),
        ("PendingKeyHealth", "trusted_from", UNSIGNED),
        ("NegativeTrustAnchorHealth", "until", UNSIGNED),
        ("Failure", "at", SIGNED),
        ("SourceReport", "next_at", MAYBE_SIGNED),
        ("Serving", "fetched_at", MAYBE_SIGNED),
        ("LastAttempt", "at", SIGNED),
        ("LastAttempt", "succeeded_at", MAYBE_SIGNED),
        ("AccountRow", "created_at", SIGNED),
        ("AccountRow", "updated_at", SIGNED),
        ("AccountChangeRow", "at", SIGNED),
        ("Identity", "expires_at", MAYBE_SIGNED),
        ("TokenRow", "created_at", SIGNED),
        ("Revision", "at", SIGNED),
        ("LogLine", "at_ms", UNSIGNED),
        ("LogPage", "oldest_at_ms", UNSIGNED),
        ("Hour", "hour", SIGNED),
        ("TopList", "names_since", SIGNED),
        ("TopBlocked", "names_since", SIGNED),
        ("Latency", "since", MAYBE_SIGNED),
        ("Attempts", "since", SIGNED),
        ("Query", "at", SIGNED),
    ];

    /// The routes whose `from` and `to` take milliseconds, as a typed time.
    const MILLIS_RANGES: &[&str] = &[
        "/api/stats/hourly",
        "/api/stats/top",
        "/api/stats/top-blocked",
        "/api/stats/latency",
        "/api/queries",
    ];

    /// A typed revision and a typed time write the plain number, as the fields did before.
    #[test]
    fn a_typed_field_writes_its_plain_number() {
        let failure = crate::routes::Failure {
            revision: tadoru_core::Revision::new(7),
            problem: String::from("refused"),
            at: tadoru_core::UnixSeconds::new(1_789_134_000),
        };
        assert_eq!(
            serde_json::to_value(&failure).unwrap(),
            serde_json::json!({"revision": 7, "problem": "refused", "at": 1_789_134_000}),
        );
        let frozen = crate::zone_freeze::Frozen {
            zone: String::from("example.test"),
            serial: dns_proto::Serial::new(2_026_112_501),
            since: tadoru_core::UnixSeconds::new(1_789_134_000),
        };
        assert_eq!(
            serde_json::to_value(&frozen).unwrap(),
            serde_json::json!({"zone": "example.test", "serial": 2_026_112_501_u32, "since": 1_789_134_000}),
        );
    }

    #[test]
    fn a_typed_field_keeps_the_schema_of_its_plain_number() {
        use utoipa::OpenApi as _;

        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let schemas = &document["components"]["schemas"];
        for (schema, field, want) in TYPED_FIELDS {
            let mut held = schemas[schema]["properties"][field].clone();
            assert!(held.is_object(), "{schema} has no field {field}");
            held.as_object_mut().unwrap().remove("description");
            held.as_object_mut().unwrap().remove("example");
            let want: serde_json::Value = serde_json::from_str(want).unwrap();
            assert_eq!(held, want, "the schema of {schema}.{field}");
        }
    }

    /// A `from` and a `to` of milliseconds state the schema of the plain number they were.
    #[test]
    fn a_typed_range_keeps_the_schema_of_its_plain_number() {
        use utoipa::OpenApi as _;

        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let want: serde_json::Value = serde_json::from_str(SIGNED).unwrap();
        for path in MILLIS_RANGES {
            let parameters = document["paths"][path]["get"]["parameters"]
                .as_array()
                .unwrap_or_else(|| panic!("{path} has no parameters"));
            for name in ["from", "to"] {
                let parameter = parameters
                    .iter()
                    .find(|parameter| parameter["name"] == name)
                    .unwrap_or_else(|| panic!("{path} has no parameter {name}"));
                assert_eq!(parameter["schema"], want, "{path} {name}");
            }
        }
    }
}
