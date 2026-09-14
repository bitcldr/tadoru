//! The API reference page, rendered from the schema document.
//!
//! One route per section: what it does, which role it needs, every parameter with its
//! type and whether it is required, the request body, the answers, and a worked example.
//! The same information as `/api/openapi.json`, in the order a person reads.
//!
//! Rendered rather than written, because a written one drifts. The schema is generated
//! from the handlers' own types (`docs/03-config-store-and-api/09-http-api.md`), so this
//! is a second rendering of the same source and not a second source. A test compares what
//! this produces with `manual/api.md` and fails when they differ, and
//! `ARIADNE_WRITE_API_REFERENCE=1 cargo test -p api` writes the file again.
//!
//! It goes in `manual/`, which is what somebody running this server reads, rather than in
//! `docs/`, which is how the server was designed. What it cannot say is why, and that
//! stays in the design tree.

use std::collections::BTreeMap;

use serde_json::Value;

/// Where the rendered page lives, from the workspace root.
pub const PAGE: &str = "manual/api.md";

/// Where a cited feature file lives, from the page.
const FEATURES: &str = "../docs/03-config-store-and-api/";

/// Where a cited decision lives, from the page.
const DECISIONS: &str = "../docs/00-project/02-decisions.md";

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
    "revisions",
    "accounts",
    "tokens",
    "query log",
    "statistics",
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
    linked(&out)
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
                        .and_then(|held| held.get("example"))
                })
        });
    if let Some(example) = answered {
        let shown = serde_json::to_string_pretty(example).unwrap_or_default();
        out.push_str(&format!("\n```json\n{shown}\n```\n"));
    }
    out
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
            [
                String::from("body"),
                format!("`{name}`"),
                kind_of(Some(property)),
                yes_or_no(needed.contains(&name.as_str())),
                one_line(property.get("description").and_then(Value::as_str)),
            ]
        })
        .collect()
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
    // `Option<T>` becomes `oneOf [null, T]`. What a reader wants is T, and the required
    // column already says whether it can be left out. Found by review.
    if let Some(one_of) = schema.get("oneOf").and_then(Value::as_array)
        && let Some(real) = one_of
            .iter()
            .find(|branch| branch.get("type").and_then(Value::as_str) != Some("null"))
    {
        return kind_of(Some(real));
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

/// The design references in the page, as links a reader can follow.
///
/// A route's own doc comment cites the design: a feature file, or a decision in the
/// log. Those names mean nothing to somebody reading `manual/`, and deleting them
/// would lose the pointer. So the page turns each one into a link into `docs/`.
///
/// The pass runs over the whole page rather than per field, because the same citation
/// arrives through a summary, a parameter and a schema field. A feature file resolves
/// against phase 03, which is the phase that owns these handlers.
/// `every_design_link_resolves` fails on a citation that names a file which is not
/// there, and a citation from another phase is exactly that.
///
/// A line inside a fenced example is left alone, and so is a name that is already a
/// link. Rewriting a command a reader copies would break it, and a link inside a link
/// is not a link at all. Found by review.
fn linked(page: &str) -> String {
    let mut out = String::new();
    let mut fenced = false;
    for line in page.split_inclusive('\n') {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            out.push_str(line);
            continue;
        }
        if fenced {
            out.push_str(line);
            continue;
        }
        out.push_str(&decisions(&files(line)));
    }
    out
}

/// Each feature file a line names, as a link.
fn files(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(open) = rest.find('`') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('`') else {
            out.push('`');
            rest = after;
            continue;
        };
        let name = &after[..close];
        // A code span that is already the text of a link stays as it is.
        let linked_already = out.ends_with('[') || after[close + 1..].starts_with("](");
        if feature_file(name) && !linked_already {
            out.push_str(&format!("[`{name}`]({FEATURES}{name})"));
        } else {
            out.push_str(&format!("`{name}`"));
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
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

/// Each `ADR-000` marker, as a link to the log.
fn decisions(page: &str) -> String {
    let mut out = String::with_capacity(page.len());
    let mut rest = page;
    while let Some(start) = rest.find(MARKER) {
        out.push_str(&rest[..start]);
        let after = &rest[start + MARKER.len()..];
        let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
        // Three digits, and nothing that runs on from them. `ADR-024draft` is a word,
        // not a citation. Found by review.
        let alone =
            !after[digits.len()..].starts_with(|character: char| character.is_alphanumeric());
        // A marker that is already a link's text stays one link. Found by review.
        let linked_already = out.ends_with('[') || after[digits.len()..].starts_with("](");
        if digits.len() == 3 && alone && !linked_already {
            out.push_str(&format!("[{MARKER}{digits}]({DECISIONS})"));
            rest = &after[digits.len()..];
        } else {
            out.push_str(MARKER);
            rest = after;
        }
    }
    out.push_str(rest);
    out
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
`ARIADNE_WRITE_API_REFERENCE=1 cargo test -p api reference` writes it again. What each
route means comes from the handlers' own doc comments and types in
`crates/api/src/routes.rs`, so a change to the API changes this page.

A markdown formatter counts as editing it. The test compares bytes, so a formatter that
pads the tables fails the build. `.prettierignore` names this file.
-->

# API Reference

Every route, with the role it needs, its parameters, its answers, and a call you can
run.

This page says what the API is. Why it is shaped this way is
[docs/03-config-store-and-api/09-http-api.md](../docs/03-config-store-and-api/09-http-api.md).

## Getting in

The API listens on a Unix domain socket, never on a port (ADR-018). Every example below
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

Four routes answer without credentials: `GET /api/health`, `GET /api/openapi.json`,
`POST /api/setup` and `POST /api/session`. Everything else answers 401 without one.

Every failure is a problem document (RFC 9457), as `application/problem+json`. That
includes a body this server cannot read: one that is not JSON, one whose JSON a route
cannot use, a missing content type, and a `PUT` body that is not text. A failure about a
file also names the setting and the line.

Two answers are the framework's own, with a bare status and no problem document. A body
past the size limit is one, and a request that outlives the timeout is the other. Neither
reaches a handler.

Two kinds of example need a value of yours before they answer as printed. A path
parameter carries a value of the shape a real one has, and it names nothing on your
server. The setup body carries a token of the right shape rather than yours. Yours is
in the state root, and the block above reads it. Every other example runs as it is.

A field a schema marks as not required is a field the answer leaves out rather than
sends as null.
"#;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The page in `manual/` is what this build renders.
    ///
    /// The schema is generated from the handlers, and this page is generated from the
    /// schema, so a route that changes without the page changing is a page that lies.
    /// Set `ARIADNE_WRITE_API_REFERENCE=1` to write it again.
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
        // `ARIADNE_WRITE_API_REFERENCE=0` overwrote the page. Found by review.
        if std::env::var("ARIADNE_WRITE_API_REFERENCE").as_deref() == Ok("1") {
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
             ARIADNE_WRITE_API_REFERENCE=1 cargo test -p api reference",
            PAGE
        );
    }

    /// Every design reference the page carries resolves to a file.
    ///
    /// The page links a cited feature file against phase 03. A route that cites a file
    /// from another phase fails here rather than shipping a dead link.
    #[test]
    fn every_design_link_resolves() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("the workspace root is two directories up")
            .to_path_buf();
        let here = root.join("manual");
        let rendered = page();
        let mut counted = 0;
        for piece in rendered.split("](").skip(1) {
            let target = piece.split(')').next().unwrap_or_default();
            if !target.starts_with("../") {
                continue;
            }
            counted += 1;
            let named = here.join(target);
            assert!(
                named.exists(),
                "{target} is linked from the page and is not there"
            );
        }
        // Counting is not enough. The page's own header carries one link, so a count
        // stays positive after the citation linking stops working. Both kinds have to
        // be there. Found by review.
        assert!(counted > 0, "the page links nothing into the design tree");
        assert!(
            rendered.contains(&format!("]({FEATURES}")),
            "no feature file is linked, so the citations are not being rendered"
        );
        assert!(
            rendered.contains(&format!("]({DECISIONS})")),
            "no decision is linked, so the markers are not being rendered"
        );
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

    /// An example is copied and run, so the linking must not touch a fenced line.
    #[test]
    fn a_fenced_line_is_left_alone() {
        let page = "before `09-http-api.md` ADR-018\n```bash\ncurl `09-http-api.md` ADR-018\n```\nafter ADR-018\n";
        let rendered = linked(page);
        assert!(rendered.contains("curl `09-http-api.md` ADR-018"));
        assert_eq!(rendered.matches(FEATURES).count(), 1);
        assert_eq!(rendered.matches(DECISIONS).count(), 2);
    }

    /// A name that is already the text of a link stays one link.
    #[test]
    fn a_link_is_not_wrapped_twice() {
        let file = "see [`09-http-api.md`](../docs/03-config-store-and-api/09-http-api.md) now";
        assert_eq!(linked(file), file);
        let decision = "see [ADR-018](../docs/00-project/02-decisions.md) now";
        assert_eq!(linked(decision), decision);
    }

    /// A marker or a name that only looks like a citation is left as it is.
    #[test]
    fn a_near_miss_is_not_a_citation() {
        assert_eq!(linked("ADR-024draft"), "ADR-024draft");
        assert_eq!(linked("ADR-12"), "ADR-12");
        assert_eq!(linked("`12--name.md`"), "`12--name.md`");
        assert_eq!(linked("`readme.md`"), "`readme.md`");
        assert!(feature_file("09-http-api.md"));
        assert!(!feature_file("9-http-api.md"));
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
