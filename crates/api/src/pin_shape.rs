//! The input of transfers over TLS in a JSON body: the shape of each such value, judged before any
//! parser can repeat it, and the fixed words of each refusal of a body whose text names one.
//!
//! A value of `primary_pins`, `primary_client_certificate`, `client_certificate` or `transfer` can
//! be a key pasted into the wrong field. A refusal goes to the caller, and the ledger and the
//! health report keep some, which a viewer reads, so no refusal of such a body repeats any part of
//! it. The scan of the text runs before the parse, because a parse keeps only the last copy of a
//! member named twice, and a later refusal could repeat a name from the copy that it dropped.

use serde_json::Value;

use crate::problem::Problem;

/// The detail of each refusal of a body whose text names a setting of transfers over TLS, where
/// the refusal is not one of the walk.
pub(crate) const RAW_WORDS: &str = "the body is refused, as the type of this answer says. The \
                                    body names a setting of transfers over TLS, so this answer \
                                    repeats no part of it. Check each member against the \
                                    reference of this route";

/// The sentence of a list of pins of a wrong shape.
const PINS: &str = "is a list of pins, each a string, or null. This answer repeats no part of the \
                    value";
/// The sentence of a flag of a wrong shape.
const FLAG: &str = "is true, false or null. This answer repeats no part of the value";
/// The sentence of a `transfer` of a wrong shape.
const TABLE: &str = "is a table of the rules of transfers, which holds allow, or null. This \
                     answer repeats no part of the value";
/// The sentence of an `allow` of a `transfer` of a wrong shape.
const RULES: &str = "is a list of tables of rules, or null. This answer repeats no part of the \
                     value";

/// The sentence of a `primary_key` of a new zone that is no string, which `POST /api/zones` judges
/// itself: the walk passes over the key, since a change of a file judges it with the file.
pub(crate) const KEY_NAME: &str = "is the name of a TSIG key, a string, or null. This answer \
                                   repeats no part of the value";

/// The details of the refusals of the walk and of [`KEY_NAME`], which [`fixed`] keeps.
pub(crate) const SENTENCES: [&str; 5] = [PINS, FLAG, TABLE, RULES, KEY_NAME];

/// The words whose text in a body makes each refusal of it fixed. `client_certificate` is part of
/// `primary_client_certificate`.
const NAMED: [&str; 3] = ["client_certificate", "primary_pins", "transfer"];

/// Whether the text of `body`, before any parse, names a setting of transfers over TLS: one of
/// [`NAMED`] in its bytes, in a JSON string once decoded, or a member name that holds `\` once
/// decoded, which a key path can read as an escape. A string that does not decode is passed over,
/// and a string that does not end ends the scan.
pub(crate) fn raw_names(body: &[u8]) -> bool {
    let holds = |text: &[u8]| {
        NAMED.iter().any(|word| {
            text.windows(word.len())
                .any(|window| window == word.as_bytes())
        })
    };
    if holds(body) {
        return true;
    }
    let mut at = 0;
    while let Some(start) = body
        .get(at..)
        .and_then(|rest| rest.iter().position(|b| *b == b'"'))
    {
        let start = at + start;
        let mut end = start + 1;
        loop {
            match body.get(end) {
                None => return false,
                Some(b'\\') => end += 2,
                Some(b'"') => break,
                Some(_) => end += 1,
            }
        }
        at = end + 1;
        let Ok(text) = serde_json::from_slice::<String>(&body[start..at]) else {
            continue;
        };
        let name = body[at..]
            .iter()
            .find(|byte| !byte.is_ascii_whitespace())
            .is_some_and(|byte| *byte == b':');
        if holds(text.as_bytes()) || (name && text.contains('\\')) {
            return true;
        }
    }
    false
}

/// Which `setting` a fixed refusal keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Setting {
    /// A refusal of a settings body: the keys of the files from the start, and none of the rest.
    Place,
    /// A refusal of `POST /api/zones`, whose `setting` is the name of a field.
    Field,
}

/// The routes that take a JSON settings body, each with the `setting` that its fixed refusals
/// keep: the `PATCH` and the check of each file of settings, `PATCH /api/zones/{id}` and its
/// check, and `POST /api/zones`. A `PUT` takes a whole file, which [`withhold`] passes. Every
/// refusal and every recorded row of such a request passes [`withhold`], so a route of them does
/// not map its own refusals.
fn settings_route(method: &axum::http::Method, path: &str) -> Option<Setting> {
    match (method.as_str(), path) {
        ("POST", "/api/zones") => Some(Setting::Field),
        ("PATCH", "/api/zones/{id}")
        | ("PATCH", "/api/server" | "/api/node" | "/api/blocking" | "/api/clients")
        | (
            "POST",
            "/api/server/check"
            | "/api/node/check"
            | "/api/blocking/check"
            | "/api/clients/check"
            | "/api/zones/{id}/check",
        ) => Some(Setting::Place),
        _ => None,
    }
}

tokio::task_local! {
    /// Set while a request of [`settings_route`] whose body names a setting of transfers over TLS
    /// runs, to the `setting` that its fixed refusals keep. The record of a refusal reads it
    /// ([`withheld_refusal`]).
    static WITHHELD: Setting;
}

/// The one choke point of the refusals of a settings body. On a route of [`settings_route`],
/// where the bytes of a JSON body, as the request brought them, name a setting of transfers over
/// TLS ([`raw_names`]), every problem document of the answer gets fixed words
/// ([`fixed_document`]), whichever check made it, and every refusal that the route records under a
/// key reads [`WITHHELD`]. It runs inside the guard of the body, which holds the bytes whole, so it
/// reads them in place.
///
/// A whole file, the body of a `PUT` and the `text/plain` body of a check, passes as it is: the
/// shipped `server.toml` names `transfer` in its comments, so a scan of its text would hide the
/// words of every refusal of every such file. Its refusals and warnings at a place of transfers
/// over TLS have the fixed words of the settings, as those of a hand edit have, and every other
/// refusal names the operator's own value of another setting.
pub(crate) async fn withhold(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let setting = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .and_then(|matched| settings_route(request.method(), matched.as_str()));
    // A check takes a whole file as `text/plain`. A `PUT` is no route of the list.
    let whole_file = request
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/plain"));
    let Some(setting) = setting.filter(|_| !whole_file) else {
        return next.run(request).await;
    };
    let (parts, body) = request.into_parts();
    // The guard of the body read it whole, within the limit of its route, so this takes the same
    // bytes and copies none. The bound of every body holds here too.
    let Ok(bytes) = axum::body::to_bytes(body, crate::MAX_BODY).await else {
        return Problem::bad_request("the body of the request could not be read").into_response();
    };
    let named = raw_names(&bytes);
    let request = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));
    if !named {
        return next.run(request).await;
    }
    let answer = WITHHELD.scope(setting, next.run(request)).await;
    fixed_answer(answer, setting).await
}

/// The most bytes of a problem document that [`fixed_answer`] reads. A problem of this API is far
/// below it.
const DOCUMENT_MAX: usize = 64 * 1024;

/// `answer` with fixed words where it is a problem document ([`fixed_document`]), its status and
/// its headers kept. A [`Problem`] has its fixed words already ([`fixed_now`]), so this pass
/// changes nothing of it. A document that does not read is answered with [`RAW_WORDS`] and its
/// status alone.
async fn fixed_answer(
    answer: axum::response::Response,
    setting: Setting,
) -> axum::response::Response {
    let problem = answer
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"application/problem+json"));
    if !problem {
        return answer;
    }
    let (mut parts, body) = answer.into_parts();
    let read = axum::body::to_bytes(body, DOCUMENT_MAX).await.ok();
    let mut document = read
        .and_then(|bytes| serde_json::from_slice::<serde_json::Map<String, Value>>(&bytes).ok())
        .unwrap_or_default();
    fixed_document(&mut document, setting, parts.status.as_u16());
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    let text = serde_json::to_string(&document).unwrap_or_default();
    axum::response::Response::from_parts(parts, axum::body::Body::from(text))
}

/// A problem document of a body whose text names a setting of transfers over TLS, with fixed
/// words: the status, the type, the title, the file, the line and every other member stay, a
/// detail of fixed words stays ([`kept_detail`]), and every other detail is [`RAW_WORDS`]. The
/// `setting` keeps what `setting` says, and the ids of the sources of a `403 needs-admin`, which a
/// body names, go.
fn fixed_document(document: &mut serde_json::Map<String, Value>, setting: Setting, status: u16) {
    let detail = document.get("detail").and_then(Value::as_str);
    if !detail.is_some_and(kept_detail) {
        document.insert(String::from("detail"), Value::from(RAW_WORDS));
    }
    let kept = match document.get("setting") {
        Some(Value::String(place)) => kept_setting(place, setting).map(Value::from),
        _ => None,
    };
    match kept {
        Some(kept) => document.insert(String::from("setting"), kept),
        None => document.remove("setting"),
    };
    document.remove("sources");
    document.remove("source");
    document
        .entry("status")
        .or_insert_with(|| Value::from(status));
}

/// Whether the request that runs now came through [`withhold`] with a body that names a setting of
/// transfers over TLS. A route that submits a change holds [`config::WithheldRows`] on the thread
/// of the applier where it does, so the rows that the applier writes name the file alone.
pub(crate) fn withheld_now() -> bool {
    WITHHELD.try_with(|_| ()).is_ok()
}

/// `work` with what [`withhold`] set for the request that runs now. A task of its own has none of it, so a route
/// whose change runs in one wraps the work here before it starts the task.
pub(crate) fn carried<F: std::future::Future>(
    work: F,
) -> impl std::future::Future<Output = F::Output> {
    let set = WITHHELD.try_with(|setting| *setting).ok();
    async move {
        match set {
            Some(setting) => WITHHELD.scope(setting, work).await,
            None => work.await,
        }
    }
}

/// The refusal that a route records under a key, and its summary, where the request runs under
/// [`withhold`] with a body that names a setting of transfers over TLS: the refusal in fixed
/// words ([`fixed`]), and a summary that names the file of `identity` alone. Every other request
/// keeps both.
pub(crate) fn withheld_refusal(
    problem: Problem,
    summary: Option<String>,
    identity: &config::Payload,
) -> (Problem, Option<String>) {
    match WITHHELD.try_with(|setting| *setting) {
        Ok(setting) => (
            fixed(problem, setting),
            Some(config::withheld_summary(identity)),
        ),
        Err(_) => (problem, summary),
    }
}

/// `problem` with fixed words ([`fixed`]) where the request that runs now came through
/// [`withhold`] with a body that names a setting of transfers over TLS, and as it is otherwise.
/// [`Problem`] calls it as it becomes an answer, so a refusal has its fixed words before it is
/// serialized, and keeps its status and its type however long its words were. A document past
/// [`DOCUMENT_MAX`] that [`fixed_answer`] cannot read is then never one of a [`Problem`].
pub(crate) fn fixed_now(problem: Problem) -> Problem {
    match WITHHELD.try_with(|setting| *setting) {
        Ok(setting) => fixed(problem, setting),
        Err(_) => problem,
    }
}

/// `problem`, a refusal of a body whose text names a setting of transfers over TLS, with fixed
/// words, as [`fixed_document`] gives a problem document.
pub(crate) fn fixed(mut problem: Problem, setting: Setting) -> Problem {
    if !kept_detail(&problem.detail) {
        problem.detail = String::from(RAW_WORDS);
    }
    problem.setting = problem
        .setting
        .as_deref()
        .and_then(|place| kept_setting(place, setting));
    problem.sources = None;
    problem.source = None;
    problem
}

/// Whether a fixed refusal keeps `detail`: a sentence of the walk, fixed words of the settings
/// ([`settings::xot_input::is_fixed`]), or the words to a session that has to turn a second factor on first. Each
/// of them repeats no part of a value.
fn kept_detail(detail: &str) -> bool {
    SENTENCES.contains(&detail)
        || settings::xot_input::is_fixed(detail)
        || detail == crate::auth::factor_rule::NEEDED
}

/// The `setting` that a fixed refusal keeps of `place`: a field whole, and a place as
/// [`settings::xot_input::kept_place`] keeps it, by the keys of the files alone.
fn kept_setting(place: &str, setting: Setting) -> Option<String> {
    match setting {
        Setting::Field => Some(place.to_owned()),
        Setting::Place => settings::xot_input::kept_place(place),
    }
}

/// A key that a TOML file writes bare, as every key of a type of the configuration is.
fn bare_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// The most bytes of the place of a refusal of the walk. A key or an index past it ends the
/// place, as a key that is not bare does, so the walk holds one buffer of this size at most,
/// however deep the body and however long its keys. The place of every key of the files is far
/// below it.
pub(crate) const PLACE_MAX: usize = 256;

/// The first wrong shape of a setting of transfers over TLS in `value`, the value of the member
/// `name`, read as a key path, at any depth: its place and its sentence. `null` passes everywhere,
/// as an omission. A name that does not read is left to the read of the route. The place is
/// built of the keys of the walk, and stops before a key that is not bare or that would take it
/// past [`PLACE_MAX`].
///
/// Each key of the path is judged as a key inside the value is: the level above it holds an
/// object. The walk borrows the value and copies none of it.
pub(crate) fn wrong_shape(name: &str, value: &Value) -> Option<(String, &'static str)> {
    let keys = toml_edit::Key::parse(name).ok()?;
    let mut walk = Walk::new();
    let (mut last, mut before, mut bare) = (None, None, true);
    // A loop, not a call for each key, so a long path takes no stack.
    let object = Value::Object(serde_json::Map::new());
    for key in &keys {
        if let Some(refused) = walk.judged(before, last, &object) {
            return Some(refused);
        }
        bare = walk.enter(key.get(), bare).1;
        before = last;
        last = Some(key.get());
    }
    walk.value(last, before, bare, value)
}

/// The place of the walk of [`wrong_shape`]: one buffer, which grows as the walk goes in and is
/// cut back as it comes out.
struct Walk {
    place: String,
}

impl Walk {
    /// A walk at the start, whose buffer holds [`PLACE_MAX`] bytes, so the place never grows it.
    fn new() -> Self {
        Self {
            place: String::with_capacity(PLACE_MAX),
        }
    }

    /// The walk at `value`, the value of the key `last`, inside `before`. The place still grows
    /// while `bare` holds.
    fn value(
        &mut self,
        last: Option<&str>,
        before: Option<&str>,
        bare: bool,
        value: &Value,
    ) -> Option<(String, &'static str)> {
        if let Some(refused) = self.judged(before, last, value) {
            return Some(refused);
        }
        match value {
            Value::Object(members) => {
                for (key, inner) in members {
                    let (mark, keeps) = self.enter(key, bare);
                    let found = self.value(Some(key), last, keeps, inner);
                    self.place.truncate(mark);
                    if found.is_some() {
                        return found;
                    }
                }
                None
            }
            Value::Array(items) => {
                for (at, inner) in items.iter().enumerate() {
                    let (mark, keeps) = self.index(at, bare);
                    let found = self.value(None, last, keeps, inner);
                    self.place.truncate(mark);
                    if found.is_some() {
                        return found;
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// The refusal of `value`, the value of the key `last` inside `before`, at the place of now,
    /// where its shape is wrong.
    fn judged(
        &self,
        before: Option<&str>,
        last: Option<&str>,
        value: &Value,
    ) -> Option<(String, &'static str)> {
        let entry =
            |items: &[Value], fits: fn(&Value) -> bool| items.iter().position(|item| !fits(item));
        let place = &self.place;
        match (before, last, value) {
            (_, _, Value::Null) => None,
            (_, Some("primary_pins" | "client_certificate"), Value::Array(items)) => {
                entry(items, Value::is_string).map(|at| (self.indexed(at), PINS))
            }
            (_, Some("primary_pins" | "client_certificate"), _) => Some((place.clone(), PINS)),
            (_, Some("primary_client_certificate"), value) if !value.is_boolean() => {
                Some((place.clone(), FLAG))
            }
            (_, Some("transfer"), value) if !value.is_object() => Some((place.clone(), TABLE)),
            (Some("transfer"), Some("allow"), Value::Array(items)) => {
                entry(items, Value::is_object).map(|at| (self.indexed(at), RULES))
            }
            (Some("transfer"), Some("allow"), _) => Some((place.clone(), RULES)),
            _ => None,
        }
    }

    /// Go in at `key`: the length of the place before it, to cut back to, and whether the place
    /// still grows.
    fn enter(&mut self, key: &str, bare: bool) -> (usize, bool) {
        let mark = self.place.len();
        let dot = usize::from(mark > 0);
        let keeps = bare && bare_key(key) && mark + dot + key.len() <= PLACE_MAX;
        if keeps {
            if dot == 1 {
                self.place.push('.');
            }
            self.place.push_str(key);
        }
        (mark, keeps)
    }

    /// Go in at the index `at` of a list, as [`Self::enter`] goes in at a key.
    fn index(&mut self, at: usize, bare: bool) -> (usize, bool) {
        let mark = self.place.len();
        let keeps = bare && push_index(&mut self.place, at);
        (mark, keeps)
    }

    /// The place of now with the index `at` of a refused entry, within [`PLACE_MAX`] as
    /// [`Self::index`] keeps it: an index that would pass the bound is left out.
    fn indexed(&self, at: usize) -> String {
        let mut place = String::with_capacity(PLACE_MAX);
        place.push_str(&self.place);
        push_index(&mut place, at);
        place
    }
}

/// Append `[at]` to `place` where it fits in [`PLACE_MAX`] whole, and say whether it did.
fn push_index(place: &mut String, at: usize) -> bool {
    use std::fmt::Write as _;
    // `[` and `]`, and at most 20 digits.
    let fits = place.len() + 22 <= PLACE_MAX;
    if fits {
        let _ = write!(place, "[{at}]");
    }
    fits
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
