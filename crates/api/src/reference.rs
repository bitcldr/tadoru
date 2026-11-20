//! The API reference page, rendered from the schema document.
//!
//! One route per section: what it does, which role it needs, every parameter with its
//! type and whether it is required, the request body, the answers, and a worked example.
//! The same information as `/api/openapi.json`, in the order a person reads.
//!
//! Rendered rather than written, because a written one drifts. The schema is generated
//! from the handlers' own types, so this is a second rendering of the same source and not
//! a second source. A test compares what this produces with `manual/api.md` and fails
//! when they differ, and `TADORU_WRITE_API_REFERENCE=1 cargo test -p api` writes the
//! file again.
//!
//! It goes in `manual/`, which is what somebody running this server reads. A doc comment
//! that cites a feature file or a decision loses that citation on the way here: the page
//! never points into `docs/` (`AGENTS.md`). The pointer stays in the code, where the
//! reader who wants it is.

use std::collections::BTreeMap;

use serde_json::Value;

/// Where the rendered page lives, from the workspace root.
pub const PAGE: &str = "manual/api.md";

/// How a decision is cited in a doc comment.
const MARKER: &str = "ADR-";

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

/// The order the groups appear in, which is the order somebody meets them.
const GROUPS: &[&str] = &[
    "health",
    "session",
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
    plain(&out)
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
        let rows = field_rows(schema);
        if rows.is_empty() {
            out.push_str("No fields.\n");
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
                    .map(field_rows)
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
    let credential = if open(operation) {
        String::new()
    } else if cookie_only(operation) && method == "get" {
        // A read needs no forgery token, and the read of the session is how a page gets it back.
        String::from(" -H \"cookie: $JAR\"")
    } else if cookie_only(operation) {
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
    // the call runs as it is shown (review of task 10, R10B-7). The credential above sends its own.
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
        if media.starts_with("text/") {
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

/// One row per property of a schema, for a request body.
fn field_rows(schema: &Value) -> Vec<[String; 5]> {
    let needed: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        return Vec::new();
    };
    properties
        .iter()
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

/// The kind of a property of a schema. A required property that can be `null` says so, because
/// the answer always holds it and `null` is one of its values. An optional one is its kind alone,
/// because the required column already says that it can be left out (review A-ZR-002).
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
    // real branch is each of them, as `anyOf` is (review of task 10, R10C-003).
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

/// The page with the design citations taken out.
///
/// A route's own doc comment cites the design: a feature file, or a decision in the log.
/// The reader of the code needs that pointer, and the reader of the manual does not have
/// the tree it names. `manual/` points into `docs/` nowhere (`AGENTS.md`), so a citation
/// stops here.
///
/// The pass runs over the whole page rather than per field, because the same citation
/// arrives through a summary, a parameter and a schema field. It takes a parenthesis whose
/// whole content is citations, and the space before it. Anything else it leaves alone, and
/// `the_page_names_no_design_file` fails on what is left, so a doc comment that cites the
/// design in the middle of a sentence is reworded rather than mangled here.
///
/// A line inside a fenced example is left alone. Rewriting a command a reader copies would
/// break it. Found by review.
fn plain(page: &str) -> String {
    let mut out = String::new();
    let mut fenced = false;
    for line in page.split_inclusive('\n') {
        // Both fences markdown has. A `~~~` block held an example this pass rewrote.
        // Found by review.
        let fence = line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~");
        if fence {
            fenced = !fenced;
            out.push_str(line);
            continue;
        }
        if fenced {
            out.push_str(line);
            continue;
        }
        out.push_str(&without_citations(line));
    }
    out
}

/// One line, with every citation-only parenthesis removed.
fn without_citations(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(open) = rest.find('(') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(')') else {
            out.push_str(&rest[..=open]);
            rest = after;
            continue;
        };
        // A link's target is a parenthesis too, and `[see](`06-config-cli.md`)` would
        // lose the target and keep the text. So a parenthesis right after a closing
        // square bracket is left alone. Found by review.
        let target = rest[..open].ends_with(']');
        let before = &rest[..open];
        if !target && all_citations(&after[..close]) {
            // A citation that opens the line takes the space after it instead of the one
            // in front of it, and the indentation in front of it stays: a list
            // continuation moved out of its list without this. Found by review.
            if out.is_empty() && before.trim().is_empty() {
                out.push_str(before);
                rest = after[close + 1..]
                    .strip_prefix(' ')
                    .unwrap_or(&after[close + 1..]);
                continue;
            }
            // The space before it goes too, or the sentence keeps a gap where the
            // citation was.
            out.push_str(before.trim_end_matches(' '));
        } else {
            // `close` is an index into `after`, which starts one past the opening
            // bracket. So the closing bracket is at `open + 1 + close`.
            out.push_str(&rest[..=open + 1 + close]);
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

/// True when a parenthesis holds nothing but citations, such as `ADR-013`,
/// `` `11-query-log.md` `` or `` `07-dnssec-validation/04-trust-anchors.md` ``, alone or in
/// a comma-separated list.
fn all_citations(inside: &str) -> bool {
    let mut any = false;
    for piece in inside.split(',') {
        let piece = piece.trim();
        if piece.is_empty() {
            return false;
        }
        let file = piece
            .strip_prefix('`')
            .and_then(|piece| piece.strip_suffix('`'))
            .is_some_and(design_path);
        if !file && !decision(piece) {
            return false;
        }
        any = true;
    }
    any
}

/// True for a feature file, with or without its phase directory in front, such as
/// `04-trust-anchors.md` or `07-dnssec-validation/04-trust-anchors.md`.
///
/// A phase directory has the shape of a feature file without the `.md`. The page test found the
/// directory form walking past a check that took the bare file name alone.
fn design_path(path: &str) -> bool {
    match path.rsplit_once('/') {
        None => feature_file(path),
        Some((directory, file)) => {
            !directory.contains('/')
                && feature_file(&format!("{directory}.md"))
                && feature_file(file)
        }
    }
}

/// True for a phase feature file, such as `12-privacy-levels.md`.
///
/// Two digits, then one or more lower-case words joined by single hyphens. A name that
/// only looks close, such as `12--name.md`, is not a file this repository has.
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

/// True for a decision marker on its own, such as `ADR-013`.
///
/// Three digits, and nothing after them. `ADR-024draft` is a word, not a citation. Found
/// by review.
fn decision(piece: &str) -> bool {
    let Some(digits) = piece.strip_prefix(MARKER) else {
        return false;
    };
    digits.len() == 3 && digits.chars().all(|digit| digit.is_ascii_digit())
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
`crates/api/src/routes.rs`, so a change to the API changes this page.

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

# A token for everything after this. It is shown once, so keep it now.
TOK=$(curl -s -X POST --unix-socket $S \
  -H "cookie: $JAR" -H "x-csrf-token: $CSRF" \
  -H 'content-type: application/json' -d '{"label":"a dashboard"}' \
  http://localhost/api/tokens \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
A="authorization: Bearer $TOK"
```

A program sends `$A`. A browser sends the cookie, and then every change also needs the
`x-csrf-token` header: a browser sends a cookie whether or not the page meant to.

Five routes answer without credentials: `GET /api/health`, `GET /api/openapi.json`,
`GET /api/setup`, `POST /api/setup` and `POST /api/session`. Everything else answers 401
without one.

One credential is not a header. A caller on the management socket whose user is the one the
server runs as, or root, is accepted as an operator for the configuration routes, the
revision routes, the blocking routes, the cache routes and the zone routes. That is what `tadoru config apply` and
`tadoru blocklist status` use, and it is why those commands need no token. Every other
route still wants a header or a cookie.

Every failure is a problem document (RFC 9457), as `application/problem+json`. That
includes a body this server cannot read: one that is not JSON, one whose JSON a route
cannot use, a missing content type, and a `PUT` body that is not text. A failure about a
file also names the setting and the line.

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

    /// The page in `manual/` is what this build renders.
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
    /// `manual/` never points into `docs/` (`AGENTS.md`). A doc comment that cites the
    /// design loses the citation on the way here, and one this pass cannot take out
    /// cleanly fails here instead. The fix is to reword that doc comment.
    #[test]
    fn the_page_names_no_design_file() {
        let rendered = page();
        assert!(
            !rendered.contains("docs/"),
            "the page points into the design tree: {}",
            around(&rendered, "docs/")
        );
        assert!(
            !rendered.contains(MARKER),
            "the page cites a decision: {}",
            around(&rendered, MARKER)
        );

        // A numbered design file with no path in front of it is a pointer too, and
        // neither check above sees one. `feature_file` is the same rule the pass uses to
        // recognize a citation. Found by review.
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

        // A sentence a citation came out of, so this proves the pass ran rather than
        // that the page is empty. Found by review of a test that counted nothing.
        assert!(
            rendered.contains("the socket gives its owner. Empty by default."),
            "the sentence a citation was taken out of is gone, so this proves nothing"
        );
    }

    /// No line of the page starts with punctuation that belongs to the line above it.
    ///
    /// A citation that opens a line takes the space after it, so a doc comment wrapped as
    /// "a value\n(`12-privacy-levels.md`). This clears" left a period alone on its own line.
    /// The pass cannot join lines, so the answer is to reword the comment. This test is what
    /// says which comment. Found by review of a page that shipped one.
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
                "line {} begins with a mark the line above it lost a citation from: {line}",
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

    /// An example is copied and run, so the pass must not touch a fenced line.
    #[test]
    fn a_fenced_line_is_left_alone() {
        let page = "a rule (ADR-018) here\n```bash\ncurl x (ADR-018) y\n```\nand (`09-http-api.md`) after\n";
        let rendered = plain(page);
        assert!(rendered.contains("curl x (ADR-018) y"), "{rendered}");
        assert!(rendered.contains("a rule here"), "{rendered}");
        assert!(rendered.contains("and after"), "{rendered}");
    }

    /// A citation goes with the space before it, and the sentence still reads.
    #[test]
    fn a_citation_goes_and_the_sentence_stays() {
        assert_eq!(
            plain("what is left (`12-privacy-levels.md`).\n"),
            "what is left.\n"
        );
        assert_eq!(
            plain("never on a port (ADR-018). Every example\n"),
            "never on a port. Every example\n"
        );
        assert_eq!(
            plain("both (ADR-013, `03-generations.md`) hold\n"),
            "both hold\n"
        );
        assert_eq!(
            plain("went before (`07-dnssec-validation/04-trust-anchors.md`).\n"),
            "went before.\n"
        );
    }

    /// A link keeps its target, and a citation that opens a line takes the space after it.
    #[test]
    fn a_link_target_and_a_line_that_opens_with_a_citation() {
        assert_eq!(
            plain("[see](`06-config-cli.md`) for more\n"),
            "[see](`06-config-cli.md`) for more\n"
        );
        assert_eq!(plain("(ADR-013) says why\n"), "says why\n");
    }

    /// A parenthesis that says something is left alone, and so is a near miss.
    #[test]
    fn a_near_miss_is_not_a_citation() {
        assert_eq!(
            plain("a note (which explains it)\n"),
            "a note (which explains it)\n"
        );
        assert_eq!(
            plain("mixed (ADR-013 and more)\n"),
            "mixed (ADR-013 and more)\n"
        );
        assert_eq!(plain("(ADR-024draft)\n"), "(ADR-024draft)\n");
        assert_eq!(plain("(ADR-12)\n"), "(ADR-12)\n");
        assert_eq!(plain("(`12--name.md`)\n"), "(`12--name.md`)\n");
        assert_eq!(plain("(`readme.md`)\n"), "(`readme.md`)\n");
        assert_eq!(plain("(`src/04-x.md`)\n"), "(`src/04-x.md`)\n");
        assert_eq!(plain("(`a/07-b/04-c.md`)\n"), "(`a/07-b/04-c.md`)\n");
        assert!(feature_file("09-http-api.md"));
        assert!(!feature_file("9-http-api.md"));
        assert!(decision("ADR-013"));
        assert!(!decision("ADR-13"));
    }

    /// The call of each route holds each header that the route requires, so a call runs as the
    /// page shows it (review of task 10, R10B-7).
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
    /// alone (review of task 10, R10C-003).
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
}
