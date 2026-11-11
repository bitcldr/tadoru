//! The change of an upload, built against the revision that the route read
//! (`11-console-parity/02-allow-and-block-lists.md`, "The work", step 4).
//!
//! Two steps, because the check of the list sits between them and needs the source as the new
//! revision names it. [`planned`] makes the new `[[source]]` array and checks the source in it.
//! [`Planned::batch`] then writes the file and the array as one batch. The applier decides,
//! under its lock, whether the batch changes anything: a route cannot answer `unchanged` from its
//! snapshot (review UP-P-003).

use std::path::{Path, PathBuf};

use axum::http::StatusCode;
use blocklist::Action;
use blocklist::gate::Limits;
use config::blocking::{Blocking, Source};

use super::identity::{Asked, ListText, place_of};
use super::owner::Owner;
use crate::problem::Problem;

/// The upload planned against one revision, before the check of its list.
#[derive(Debug, Clone)]
pub struct Planned {
    place: PathBuf,
    source: Source,
    limits: Limits,
    /// The `Set` of the `source` array, where the upload changes it.
    set: Option<config::Payload>,
    created: bool,
}

/// What an upload writes into the revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// The list file, then the `Set` of the `source` array where it changes. The same text with the
    /// same source is the list file alone, and the applier answers that it writes what runs.
    pub batch: config::Payload,
    /// Whether the batch adds the `[[source]]`.
    pub created: bool,
}

/// Plan the upload of `asked` into `blocking`, the file of the revision that the route read, where
/// `owner_of` gave `owner`.
///
/// `root` is the config root. The check of the new file looks at each step of each `path` source
/// under it, as the applier does: 64 sources of 8 steps, 512 looks at most. So the route runs this
/// on a blocking thread and waits for it by the deadline. It holds no text, so it needs no
/// `Charge`. A plan that starts at or past `deadline` looks at nothing and answers `503
/// out-of-time` (review UP-P-004).
///
/// A file that the applier would refuse for its sources, such as a 65th one, is its `422`, with
/// the words of the applier, before the check reads the list. The check leaves out the entries and
/// the patterns of the file, which do not change a source or its limits. The applier checks the
/// whole file at the submit.
pub fn planned(
    blocking: &Blocking,
    owner: Owner<'_>,
    asked: &Asked,
    root: &Path,
    deadline: tokio::time::Instant,
) -> Result<Planned, Problem> {
    if tokio::time::Instant::now() >= deadline {
        return Err(crate::routes::out_of_time());
    }
    let place = place_of(&asked.source);
    let mut raw = config::raw::Blocking::from(blocking);
    let mut sources = raw.source.take().unwrap_or_default();
    let created = match owner {
        Owner::New => {
            sources.push(config::raw::Source {
                id: Some(asked.source.as_str().to_string()),
                path: Some(place.display().to_string()),
                // A block source writes no `action`, so an older build reads the file (decision 343).
                action: (asked.action == Some(Action::Allow))
                    .then(|| String::from(Action::Allow.word())),
                ..config::raw::Source::default()
            });
            true
        }
        Owner::Uploaded(source) => {
            let Some(action) = asked.action.filter(|action| *action != source.action()) else {
                // Nothing in the `[[source]]` changes: the source and its limits are those of the
                // revision, and the file is not checked again.
                return Ok(Planned {
                    place,
                    source: source.clone(),
                    limits: blocking.limits_for(source),
                    set: None,
                    created: false,
                });
            };
            let entry = sources
                .iter_mut()
                .find(|entry| entry.id.as_deref() == Some(asked.source.as_str()))
                .ok_or_else(|| internal("the source of the upload is not in its file"))?;
            entry.action = (action == Action::Allow).then(|| String::from(action.word()));
            // An allow source refuses `exceptions`, so the turn to allow takes it out (review
            // AB-A-017).
            if action == Action::Allow {
                entry.exceptions = None;
            }
            false
        }
    };
    let value = toml::Value::try_from(&sources)
        .map_err(|error| internal(&format!("the sources did not write as TOML: {error}")))?
        .to_string();
    raw.source = Some(sources);
    raw.block = None;
    raw.allow = None;
    raw.regex = None;
    let new = Blocking::validate(raw, &root.join(config::blocking::FILE))
        .map_err(|error| Problem::invalid(&error))?;
    let source = new
        .sources()
        .iter()
        .find(|source| source.id() == &asked.source)
        .ok_or_else(|| internal("the new file lost the source of the upload"))?;
    Ok(Planned {
        place,
        source: source.clone(),
        limits: new.limits_for(source),
        set: Some(config::Payload::Set {
            path: PathBuf::from(config::blocking::FILE),
            setting: String::from("source"),
            value,
        }),
        created,
    })
}

impl Planned {
    /// The source as the new revision names it, for the check of the list.
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// Its limits in the new revision, for the check of the list.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// The batch of the upload of `text`, against `held`, the manifest of the same revision: a
    /// `CreateFile` of the place where the revision holds no file there, and else a `ReplaceFile`.
    /// It moves the text into the batch, so the thread that runs it keeps the `Charge`.
    pub fn batch(self, text: ListText, held: &config::generation::Digests) -> Built {
        let content = text.into_content();
        let file = match held.contains_key(&self.place) {
            true => config::Payload::ReplaceFile {
                path: self.place,
                content,
            },
            false => config::Payload::CreateFile {
                path: self.place,
                content,
            },
        };
        let batch = match self.set {
            Some(set) => config::Payload::Batch(vec![file, set]),
            None => config::Payload::Batch(vec![file]),
        };
        Built {
            batch,
            created: self.created,
        }
    }
}

/// A `500` of a defect of this build, with nothing submitted.
fn internal(detail: &str) -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "The upload could not be planned",
        detail,
    )
}

#[cfg(test)]
#[path = "batch_tests.rs"]
mod tests;
