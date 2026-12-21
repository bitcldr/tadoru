//! The update rules of a primary zone in `GET /api/zones/{id}`: the `[update]` table of its
//! `zone.toml` as the file wrote it.
//!
//! The row does not come from the checked policy of the zone, because that policy is not what the
//! file says. It fills each aging interval that the file leaves out with 7 days, and its rules hold
//! the canonical forms of their networks, keys and names. So the route reads the raw file of the
//! revision of the read.

use std::time::Duration;
use tadoru_core::Revision;

use serde::Serialize;

use crate::ApiState;

/// How long the read of `zone.toml` may take. The read has no deadline of its own below the bound of
/// every request, so it has this one, and a read past it gives no `update`.
const UPDATE_LOOK: Duration = Duration::from_secs(2);

/// The `[update]` table of the `zone.toml` of a primary zone, as the file writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct UpdateRow {
    /// The rules, one for each `[[update.allow]]`, in the order of the file. `null` where the file
    /// names none, so the zone takes no update.
    #[schema(required = true)]
    pub allow: Option<Vec<UpdateAllowRow>>,
    /// The `[update.aging]` table. `null` where the file has none.
    #[schema(required = true)]
    pub aging: Option<UpdateAgingRow>,
}

/// One `[[update.allow]]` as the file writes it. A key that the file leaves out is absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct UpdateAllowRow {
    /// The networks a sender comes from, in the text of the file: `2001:DB8::/32` stays so, and is
    /// not `2001:db8::/32`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub from: Option<Vec<String>>,
    /// The names of the TSIG keys that sign the update, in the text of the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub key: Option<Vec<String>>,
    /// The names that the rule covers, in the text of the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub names: Option<Vec<String>>,
    /// The types that the rule covers, in the text of the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub types: Option<Vec<String>>,
    /// Whether the rule takes an update over UDP, where the file says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub udp: Option<bool>,
}

/// `[update.aging]` as the file writes it: each interval is `null` where the file leaves it out,
/// and not the 7 days that apply then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct UpdateAgingRow {
    /// How long after a refresh a further refresh of a record changes nothing, such as `"7d"`.
    #[schema(required = true)]
    pub no_refresh_interval: Option<String>,
    /// How long after the no-refresh interval a record that nobody refreshed stays, such as `"36h"`.
    #[schema(required = true)]
    pub refresh_interval: Option<String>,
}

impl UpdateRow {
    /// The row of the `[update]` table of a file. A file with no such table gives a row with both
    /// parts `null`, so a client tells a zone that takes no update from a file that did not read.
    pub fn of(table: Option<settings::raw::ZoneUpdate>) -> Self {
        let table = table.unwrap_or_default();
        Self {
            allow: table.allow.map(|rules| {
                rules
                    .into_iter()
                    .map(|rule| UpdateAllowRow {
                        from: rule.from,
                        key: rule.key,
                        names: rule.names,
                        types: rule.types,
                        udp: rule.udp,
                    })
                    .collect()
            }),
            aging: table.aging.map(|aging| UpdateAgingRow {
                no_refresh_interval: aging.no_refresh_interval,
                refresh_interval: aging.refresh_interval,
            }),
        }
    }
}

/// The `[update]` table of `zones/<id>/zone.toml` of `revision`, as raw text of the file.
///
/// The read of the file and its parse run on a blocking thread, with a place of
/// [`crate::LOOKING_AT_ONCE`] and in [`UPDATE_LOOK`]. A file that does not read or does not parse,
/// no free place, and a read that runs out of time give `None`, and a line of the log says which.
/// The rest of the row of the zone answers as it does without it.
pub(crate) async fn update_of(
    state: &ApiState,
    revision: u64,
    id: &zone::ZoneId,
) -> Option<UpdateRow> {
    let Ok(place) = std::sync::Arc::clone(&state.looking).try_acquire_owned() else {
        tracing::warn!(
            target: "api::zones",
            zone = %id,
            revision,
            "the update rules of a zone were not read: no place was free"
        );
        return None;
    };
    let config = std::sync::Arc::clone(&state.config);
    let path = std::path::PathBuf::from(format!("zones/{id}/zone.toml"));
    let look = tokio::task::spawn_blocking(move || {
        let _place = place;
        read_in(&config, revision, &path)
    });
    // The line of the log is written here, on the task that serves the request, and not on the
    // blocking thread.
    let fault = match tokio::time::timeout(UPDATE_LOOK, look).await {
        Ok(Ok(Ok(table))) => return Some(UpdateRow::of(table)),
        Ok(Ok(Err(fault))) => fault,
        Ok(Err(error)) => crate::problem::ended(&error).to_string(),
        Err(_) => String::from("the read did not end in time"),
    };
    tracing::error!(
        target: "api::zones",
        zone = %id,
        revision,
        fault,
        "the update rules of a zone were not read"
    );
    None
}

/// `[update]` of the file `path` of `revision`, or what is wrong with the file, in words that
/// quote no value of it.
fn read_in(
    config: &config::ConfigManager,
    revision: u64,
    path: &std::path::Path,
) -> Result<Option<settings::raw::ZoneUpdate>, String> {
    let bytes = match config.file_of(Revision::new(revision), path) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Err(String::from("the revision has no such file")),
        Err(error) => return Err(error.logged().to_string()),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| String::from("the file is not UTF-8"))?;
    toml::from_str::<settings::raw::Zone>(text)
        .map(|file| file.update)
        .map_err(|error| file_io::toml_line::unread_at(text, &error))
}
