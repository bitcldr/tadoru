//! The answer of `GET /api/blocking`: the settings of the file, and the defaults of the gates.

use std::borrow::Cow;

use blocklist::gate::Limits;
use serde::Serialize;

/// The member of the read that the file does not hold, and that a body sent back drops.
pub(crate) const GATE_DEFAULTS: &str = "gate_defaults";

/// What `GET /api/blocking` answers: the settings of `blocking.toml` as `raw::Blocking` gives them,
/// and `gate_defaults`.
///
/// The type of the file and of the body of a patch stays `raw::Blocking`, so the file gains no key.
/// Its component keeps the name `Blocking`, with every key required: a read gives each setting, with
/// `null` where no one value applies.
#[derive(Serialize)]
pub(crate) struct BlockingRead {
    #[serde(flatten)]
    settings: settings::raw::Blocking,
    gate_defaults: GateDefaults,
}

impl BlockingRead {
    /// The read of `settings`, with the defaults of this build.
    pub(crate) fn of(settings: settings::raw::Blocking) -> Self {
        Self {
            settings,
            gate_defaults: GateDefaults::of_this_build(),
        }
    }
}

impl utoipa::PartialSchema for BlockingRead {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::schema::Schema;
        use utoipa::openapi::{Ref, RefOr};
        let mut file = <settings::raw::Blocking as utoipa::PartialSchema>::schema();
        if let RefOr::T(Schema::Object(object)) = &mut file {
            object.properties.insert(
                String::from(GATE_DEFAULTS),
                RefOr::Ref(Ref::from_schema_name("GateDefaults")),
            );
        }
        file
    }
}

impl utoipa::ToSchema for BlockingRead {
    fn name() -> Cow<'static, str> {
        Cow::Borrowed("Blocking")
    }

    fn schemas(
        schemas: &mut Vec<(
            String,
            utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
        )>,
    ) {
        <settings::raw::Blocking as utoipa::ToSchema>::schemas(schemas);
        schemas.push((
            String::from("GateDefaults"),
            <GateDefaults as utoipa::PartialSchema>::schema(),
        ));
        <GateDefaults as utoipa::ToSchema>::schemas(schemas);
    }
}

/// The numbers that a gate of a source takes where neither the source nor the file names one.
///
/// A source with a `url` takes `url`, and a source with a `path` takes `path`. They differ in
/// `min_rules` alone. A key sent back in a body is dropped, whatever its value, and writes nothing.
#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct GateDefaults {
    /// For a source with a `url`: a list that a publisher serves.
    url: GateLimits,
    /// For a source with a `path`: a file in the config root, which is a list that you typed.
    path: GateLimits,
}

impl GateDefaults {
    fn of_this_build() -> Self {
        Self {
            url: GateLimits::of(Limits::published()),
            path: GateLimits::of(Limits::from_a_file()),
        }
    }
}

/// The six gates of a source, as the keys of `blocking.toml` name them.
#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct GateLimits {
    /// The fewest rules of its action that a body may compile to.
    min_rules: u32,
    /// The most decoded bytes that a body may hold.
    max_source_bytes: u64,
    /// The most of the lines of a body that may be unreadable, as a percentage.
    max_invalid_percent: u32,
    /// The least of the rules that a source held before, that a new body must still hold, as a
    /// percentage.
    min_share_percent: u32,
    /// The most bytes that a compiled set may take.
    max_compiled_bytes: u64,
    /// How far below the count of its own header a body may read, as a percentage.
    max_count_drift_percent: u32,
}

impl GateLimits {
    fn of(limits: Limits) -> Self {
        Self {
            min_rules: limits.rules,
            max_source_bytes: limits.bytes,
            max_invalid_percent: limits.invalid_percent,
            min_share_percent: limits.share_percent,
            max_compiled_bytes: u64::try_from(limits.compiled_bytes).unwrap_or(u64::MAX),
            max_count_drift_percent: limits.drift_percent,
        }
    }
}

/// `body` without the member `gate_defaults`, where it is a JSON object that holds one.
///
/// The read of `GET /api/blocking` holds it, and a whole read sent back with `PATCH` or `POST
/// /api/blocking/check` holds it too. The file has no such key, so a body that kept it would be
/// refused, by the body reader for an object and by the applier as an unknown key for other values.
/// It is dropped whatever its value, before the body is read as
/// settings, so the key of an idempotency and the text that the change writes are those of the same
/// read without it. Any other body, any body that is not JSON, and a body that names a member or a
/// setting twice, is as it came, so each refusal of it keeps its words.
pub(crate) fn without_gate_defaults<'a>(
    headers: &axum::http::HeaderMap,
    body: &'a [u8],
) -> Cow<'a, [u8]> {
    let json = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(crate::problem::says_json);
    if !json {
        return Cow::Borrowed(body);
    }
    let Ok(serde_json::Value::Object(mut object)) = serde_json::from_slice(body) else {
        return Cow::Borrowed(body);
    };
    // A body that names a member or a setting twice goes as it came, so its refusal judges what was
    // sent: the read above keeps the last copy alone, and a body written again from it would not
    // hold the first.
    if std::str::from_utf8(body)
        .is_ok_and(|text| crate::routes::names_one_thing_twice(text, object.keys()))
    {
        return Cow::Borrowed(body);
    }
    if object.remove(GATE_DEFAULTS).is_none() {
        return Cow::Borrowed(body);
    }
    match serde_json::to_vec(&serde_json::Value::Object(object)) {
        Ok(dropped) => Cow::Owned(dropped),
        Err(_) => Cow::Borrowed(body),
    }
}
