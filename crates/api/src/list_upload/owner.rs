//! Who owns the list file of an upload.
//!
//! Source ids are unique and paths are not, so another source can read `blocklists/<id>.txt`. An
//! upload never changes the input of another source. Each rule compares `list_path()`, so
//! `./blocklists/<id>.txt` is the same file.

use axum::http::StatusCode;
use blocklist::SourceId;
use settings::blocking::{Blocking, Origin, Source};

use super::identity::place_of;
use crate::problem::Problem;

/// Which route asks who owns a list file: the upload or the delete. Its own type, and not
/// [`super::landing::Act`], because the import of the entries names no list file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// `PUT /api/blocking/sources/{id}/list`.
    Upload,
    /// `DELETE /api/blocking/sources/{id}/list`.
    Delete,
}

/// Who reads the place of the list, in the revision that the route read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner<'a> {
    /// No source has the id, and no other source reads the place, so the upload adds the source. A
    /// file at the place that no source reads, an orphan, is replaced.
    New,
    /// The source of the id reads the place.
    Uploaded(&'a Source),
}

/// Why an upload cannot write the place of its list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unowned {
    /// The source of the id reads a URL, or a path other than the place.
    NotUploaded { origin: Origin },
    /// Another source reads the place: the first one in the order of the file.
    Shared { by: SourceId },
}

/// Who owns the place of the list of source `id` in `blocking`.
///
/// A source of the id that reads elsewhere is refused before a shared file: the request names the
/// wrong source first. A path in another case, such as `Blocklists/a.txt`, is not the place.
pub fn owner_of<'a>(blocking: &'a Blocking, id: &SourceId) -> Result<Owner<'a>, Unowned> {
    let place = place_of(id);
    let own = blocking.sources().iter().find(|source| source.id() == id);
    if let Some(source) = own
        && source.list_path().as_ref() != Some(&place)
    {
        return Err(Unowned::NotUploaded {
            origin: source.origin().clone(),
        });
    }
    let shared = blocking
        .sources()
        .iter()
        .find(|source| source.id() != id && source.list_path().as_ref() == Some(&place));
    if let Some(other) = shared {
        return Err(Unowned::Shared {
            by: other.id().clone(),
        });
    }
    Ok(own.map_or(Owner::New, Owner::Uploaded))
}

impl Unowned {
    /// The `409` of this refusal of `act` on source `id`, with `file` the place of its list. The
    /// words of the upload are as they were before the delete came. A list that another source
    /// reads names that source in `source` too, so a client reads no id from the words.
    pub fn problem(&self, id: &SourceId, act: Act) -> Problem {
        let place = place_of(id);
        let problem = match self {
            Self::NotUploaded { origin } => {
                // The scheme and the host of a URL alone, never its path or its query, which can
                // hold a token: the words go into the answer and, with a key, into the ledger.
                let reads = match origin {
                    Origin::Url(url) => format!("a list at {}", scheme_and_host(url)),
                    Origin::Path(path) => path.display().to_string(),
                };
                let detail = match act {
                    Act::Upload => format!(
                        "source {id} reads {reads}, and an upload writes only the list of a \
                         source that reads {}. Upload it under another id, or change the source \
                         with PATCH /api/blocking",
                        place.display()
                    ),
                    Act::Delete => format!(
                        "source {id} reads {reads}, and a delete removes only the list of a \
                         source that reads {}. Remove the source with PATCH /api/blocking",
                        place.display()
                    ),
                };
                Problem::new(
                    StatusCode::CONFLICT,
                    "source-not-uploaded",
                    "The source reads its list from somewhere else",
                    detail,
                )
            }
            Self::Shared { by } => Problem::new(
                StatusCode::CONFLICT,
                "list-shared",
                "Another source reads this list",
                match act {
                    Act::Upload => format!(
                        "source {by} reads {} too, and an upload never changes the list of \
                         another source. Upload it under another id, or change path of source \
                         {by} first",
                        place.display()
                    ),
                    Act::Delete => format!(
                        "source {by} reads {} too, and a delete never removes the list of another \
                         source. Change path of source {by} first",
                        place.display()
                    ),
                },
            ),
        };
        let source = match self {
            Self::Shared { by } => Some(Box::from(by.as_str())),
            Self::NotUploaded { .. } => None,
        };
        Problem {
            file: Some(place.display().to_string()),
            source,
            ..problem
        }
    }
}

/// The scheme and the host of `url`, such as `https://lists.example`, with no port, path, query or
/// fragment. A URL of a source is checked as `https` with no user or password, so nothing before
/// the host is secret.
pub(crate) fn scheme_and_host(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = match authority.strip_prefix('[') {
        Some(inside) => inside
            .split_once(']')
            .map_or(authority, |(address, _)| &authority[..address.len() + 2]),
        None => authority.split(':').next().unwrap_or_default(),
    };
    format!("{scheme}://{host}")
}

#[cfg(test)]
#[path = "owner_tests.rs"]
mod tests;
