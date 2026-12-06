//! The writes of publication: one command for each step, run once, never again. A write waits
//! for the rate limit of GitHub that the reads keep, and comes at least `PACE` after the one
//! before it. What it answered is all it gives: the loop of `flow.rs` reads GitHub again to see
//! what the write did.

use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use super::{Program, Reader};
use crate::error::Error;
use crate::github::{self, Answer};
use crate::plan::Plan;
use crate::publication::{AssetId, Marks, ReleaseId};
use crate::registry;
use crate::run::{Attempt, Limits, escaped};

/// The most characters of the body of a release on GitHub.
#[cfg(test)]
pub const NOTES_LIMIT: usize = 125_000;

/// Where the notes are cut, the notice included: below the limit of GitHub, which may count
/// characters another way, such as an emoji as two.
pub const NOTES_CUT: usize = 120_000;

/// The least time between two writes, as GitHub asks of a series of writes.
pub const PACE: Duration = Duration::from_secs(1);

/// The time that a write of JSON, or a deletion, may take.
pub(super) const JSON_WRITE: Duration = Duration::from_secs(60);
/// The time that an upload of one archive may take.
const UPLOAD: Duration = Duration::from_secs(600);
/// The time that the push of the image may take.
const PUSH: Duration = Duration::from_secs(1200);

/// The output kept of a write: its headers and a short answer.
const WRITE_LIMITS: Limits = Limits {
    stdout: 1 << 20,
    stderr: 64 << 10,
};

/// The output kept of the notes that GitHub writes.
const NOTES_LIMITS: Limits = Limits {
    stdout: 2 << 20,
    stderr: 64 << 10,
};

/// How a write ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    /// It answered that it is done.
    Done,
    /// It answered otherwise, or not at all: GitHub may or may not hold it. The text is its
    /// answer, for a message.
    Failed(String),
}

/// The JSON of a new draft.
#[derive(serde::Serialize)]
struct NewDraft<'a> {
    tag_name: &'a str,
    target_commitish: &'a str,
    name: &'a str,
    body: &'a str,
    draft: bool,
    prerelease: bool,
}

/// The JSON that publishes a draft.
#[derive(serde::Serialize)]
struct Publication {
    draft: bool,
    prerelease: bool,
    make_latest: &'static str,
}

impl Reader<'_, '_> {
    /// The notes of the release: GitHub writes them from `notes_from` to the planned commit, and
    /// they are cut to the limit of a body. The call changes nothing, so it is a read.
    pub fn notes(&mut self, plan: &Plan) -> Result<String, Error> {
        #[derive(Deserialize)]
        struct Notes {
            body: String,
        }
        let endpoint = format!("repos/{}/releases/generate-notes", self.repository);
        let mut args = vec![
            "api".to_owned(),
            "--include".to_owned(),
            "-X".to_owned(),
            "POST".to_owned(),
            endpoint,
            "-f".to_owned(),
            format!("tag_name={}", plan.tag),
            "-f".to_owned(),
            format!("target_commitish={}", plan.sha.as_str()),
        ];
        if let Some(from) = &plan.notes_from {
            args.extend(["-f".to_owned(), format!("previous_tag_name={from}")]);
        }
        args.extend(["--jq".to_owned(), "{body}".to_owned()]);
        let what = format!("the notes of {}", plan.tag);
        let length = self.budget.first;
        let notes: Notes = self.until(length, |reader, until| {
            let mut found: Vec<Notes> = reader.gh(until, &what, &args, NOTES_LIMITS)?;
            match found.len() {
                1 => Ok(found.remove(0)),
                count => Err(super::Miss::Stop(Error::GhCount {
                    what: what.clone(),
                    count,
                })),
            }
        })?;
        let compare = match &plan.notes_from {
            Some(from) => format!(
                "https://github.com/{}/compare/{from}...{}",
                self.repository, plan.tag
            ),
            None => format!(
                "https://github.com/{}/commits/{}",
                self.repository, plan.tag
            ),
        };
        Ok(cut_notes(
            &notes.body,
            &format!("\n\nThe notes are cut here. All changes: {compare}\n"),
        ))
    }

    /// Creates the draft of the plan with `notes`, through a request file in `requests`.
    pub fn create_draft(
        &mut self,
        plan: &Plan,
        marks: Marks,
        notes: &str,
        requests: &Path,
    ) -> Result<Sent, Error> {
        let body = NewDraft {
            tag_name: &plan.tag,
            target_commitish: plan.sha.as_str(),
            name: &plan.tag,
            body: notes,
            draft: true,
            prerelease: marks.prerelease(),
        };
        let file = request(requests, "create.json", &body)?;
        let endpoint = format!("repos/{}/releases", self.repository);
        let args = write_args("POST", &endpoint, &[], &file, "{id}");
        self.write_gh(&args, JSON_WRITE)
    }

    /// Deletes the asset `asset`.
    pub fn delete_asset(&mut self, asset: AssetId) -> Result<Sent, Error> {
        let endpoint = format!("repos/{}/releases/assets/{asset}", self.repository);
        self.delete(endpoint)
    }

    /// Deletes what the API path `endpoint` names, once.
    fn delete(&mut self, endpoint: String) -> Result<Sent, Error> {
        let args = vec![
            "api".to_owned(),
            "--include".to_owned(),
            "-X".to_owned(),
            "DELETE".to_owned(),
            endpoint,
        ];
        self.write_gh(&args, JSON_WRITE)
    }

    /// Uploads the file `name` of the payload copy in `payload` to `url`, the checked URL of the
    /// uploads of its release.
    pub fn upload_asset(&mut self, url: &str, payload: &Path, name: &str) -> Result<Sent, Error> {
        let file = payload.join(name);
        let header = ["-H", "Content-Type: application/octet-stream"];
        let args = write_args("POST", url, &header, &file, "{name}");
        self.write_gh(&args, UPLOAD)
    }

    /// Publishes the draft `id` with its mark.
    pub fn publish(&mut self, id: ReleaseId, marks: Marks, requests: &Path) -> Result<Sent, Error> {
        let body = Publication {
            draft: false,
            prerelease: marks.prerelease(),
            make_latest: if marks == Marks::Latest {
                "true"
            } else {
                "false"
            },
        };
        let file = request(requests, "publish.json", &body)?;
        let endpoint = format!("repos/{}/releases/{id}", self.repository);
        let args = write_args("PATCH", &endpoint, &[], &file, "{id}");
        self.write_gh(&args, JSON_WRITE)
    }

    /// Pushes the image archive of the payload copy in `payload` to the image tag of the plan,
    /// with its digests kept, so the index digest is the one that `check-payload` printed.
    pub fn push_image(&mut self, plan: &Plan, payload: &Path) -> Result<Sent, Error> {
        let archive = payload.join(crate::image::file(&plan.version));
        let args = vec![
            "copy".to_owned(),
            "--all".to_owned(),
            "--preserve-digests".to_owned(),
            format!("oci-archive:{}", archive.display()),
            registry::reference(&plan.image, &plan.version),
        ];
        self.before_write(&args)?;
        let ran = (self.outside.run)(Program::Skopeo, &args, PUSH, registry::LIMITS);
        self.last_write = Some((self.outside.now)());
        Ok(match started(ran)? {
            Ok(Attempt::Ended { code: Some(0), .. }) => Sent::Done,
            Ok(other) => Sent::Failed(skopeo_answer(&other)),
            Err(after) => Sent::Failed(after),
        })
    }

    /// Runs one write of gh, once.
    fn write_gh(&mut self, args: &[String], deadline: Duration) -> Result<Sent, Error> {
        self.before_write(args)?;
        let ran = (self.outside.run)(Program::Gh, args, deadline, WRITE_LIMITS);
        self.last_write = Some((self.outside.now)());
        let attempt = match started(ran)? {
            Ok(attempt) => attempt,
            Err(after) => return Ok(Sent::Failed(after)),
        };
        Ok(match github::written(&attempt, (self.outside.wall)()) {
            Answer::Done(_) => Sent::Done,
            Answer::Limited { wait, detail } => {
                // The write was refused for the limit: the reads that follow wait it out.
                let now = (self.outside.now)();
                self.cooldown = Some(
                    now.checked_add(wait)
                        .map_or(super::Cooldown::Beyond, super::Cooldown::Until),
                );
                Sent::Failed(detail)
            }
            Answer::Again(detail) | Answer::Unusable(detail) | Answer::Refused { detail, .. } => {
                Sent::Failed(detail)
            }
        })
    }

    /// Waits until the pace and the rate limit of GitHub allow a write: `PACE` after the end of
    /// the write before, or after the start of this run, and the end of a rate limit. A wait past
    /// the time of a read after a write stops the run before the write.
    fn before_write(&mut self, args: &[String]) -> Result<(), Error> {
        let now = (self.outside.now)();
        let paced = self
            .last_write
            .and_then(|last| last.checked_add(PACE))
            .filter(|ready| *ready > now)
            .map(|ready| ready - now);
        let cooled = match self.cooldown {
            Some(super::Cooldown::Until(end)) if end > now => Some(end - now),
            Some(super::Cooldown::Beyond) => Some(Duration::MAX),
            _ => None,
        };
        let wait = paced.max(cooled).unwrap_or_default();
        if wait > self.budget.settle {
            return Err(Error::RateLimited {
                what: format!("the write {}", args.join(" ")),
                wait: wait.as_secs(),
                left: self.budget.settle.as_secs(),
            });
        }
        if !wait.is_zero() {
            (self.outside.sleep)(wait);
        }
        Ok(())
    }
}

/// The arguments of a write of `gh api --include` with `method`, the request `file`, and
/// `filter` for its answer.
fn write_args(
    method: &str,
    endpoint: &str,
    extra: &[&str],
    file: &Path,
    filter: &str,
) -> Vec<String> {
    let mut args = vec![
        "api".to_owned(),
        "--include".to_owned(),
        "-X".to_owned(),
        method.to_owned(),
    ];
    args.extend(extra.iter().map(|arg| (*arg).to_owned()));
    args.extend([
        endpoint.to_owned(),
        "--input".to_owned(),
        file.display().to_string(),
        "--jq".to_owned(),
        filter.to_owned(),
    ]);
    args
}

/// Writes `body` as JSON to the new or replaced file `name` in `requests`.
fn request(
    requests: &Path,
    name: &str,
    body: &impl serde::Serialize,
) -> Result<std::path::PathBuf, Error> {
    let path = requests.join(name);
    let failed = |detail: String| Error::Request {
        path: path.clone(),
        detail,
    };
    let text = serde_json::to_vec(body).map_err(|error| failed(error.to_string()))?;
    std::fs::write(&path, text).map_err(|error| failed(error.to_string()))?;
    Ok(path)
}

/// A write that ran: its attempt, or the failure of the runner after the program started, such as
/// a pipe that broke. The program may have done its work, so that is an uncertain write, not an
/// error. Only a program that could not start is an error: it sent nothing.
fn started(ran: Result<Attempt, Error>) -> Result<Result<Attempt, String>, Error> {
    match ran {
        Ok(attempt) => Ok(Ok(attempt)),
        Err(error @ Error::Start { .. }) => Err(error),
        Err(error) => Ok(Err(error.to_string())),
    }
}

/// What skopeo answered to a push that did not end with 0, for a message.
fn skopeo_answer(attempt: &Attempt) -> String {
    match attempt {
        Attempt::TimedOut { after } => format!("no answer within {} s", after.as_secs_f32()),
        Attempt::TooLong { stream, limit } => format!("more than {limit} bytes on {stream}"),
        Attempt::Ended { code, stderr, .. } => {
            let exit = code.map_or("a signal".to_owned(), |code| format!("exit {code}"));
            let last = stderr.lines().rev().find(|line| !line.trim().is_empty());
            let line: String = last
                .unwrap_or("nothing on stderr")
                .chars()
                .take(300)
                .collect();
            format!("{exit}: {}", escaped(&line))
        }
    }
}

/// `body` cut where it passes `NOTES_CUT`: whole lines, counted in characters, up to the room
/// that `notice` leaves, then `notice`. A body within it stays as it is.
pub fn cut_notes(body: &str, notice: &str) -> String {
    if body.chars().count() <= NOTES_CUT {
        return body.to_owned();
    }
    let room = NOTES_CUT.saturating_sub(notice.chars().count());
    let mut kept = String::new();
    let mut count = 0;
    for line in body.split_inclusive('\n') {
        let length = line.chars().count();
        if count + length > room {
            break;
        }
        kept.push_str(line);
        count += length;
    }
    kept.push_str(notice);
    kept
}

/// The URL of an upload of `name` to the release `id` of `repository`, from `template`, the
/// `upload_url` that GitHub gives: `https://uploads.github.com/repos/{repository}/releases/{id}/
/// assets` and an optional `{?name,label}`. Anything else is refused before any request.
pub fn upload_url(
    template: &str,
    repository: &str,
    id: ReleaseId,
    name: &str,
) -> Result<String, Error> {
    let base = format!("https://uploads.github.com/repos/{repository}/releases/{id}/assets");
    let rest = template.strip_prefix(&base);
    if !matches!(rest, Some("" | "{?name,label}")) {
        return Err(Error::UploadUrl {
            url: escaped(template),
            expected: base,
        });
    }
    let encoded: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    Ok(format!("{base}?name={encoded}"))
}

/// A hint for a write that GitHub refused, from the words of its answer: a refusal that every
/// rerun meets. The hint changes no decision.
pub fn hint(answer: &str, tag: &str) -> String {
    let lower = answer.to_ascii_lowercase();
    if lower.contains("workflow") {
        " GitHub may refuse a release of a commit whose workflow files differ from main without the workflows permission, which the job token cannot hold; then every rerun fails the same way, so raise the version in Cargo.toml and tag it from main.".to_owned()
    } else if lower.contains("immutable") {
        format!(
            " GitHub may keep the name of the tag {tag} of a deleted immutable release; then this version can never be published again, so raise the version in Cargo.toml."
        )
    } else {
        String::new()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn id(value: u64) -> ReleaseId {
        serde_json::from_value(serde_json::json!(value)).expect("id")
    }

    #[test]
    fn notes_within_the_cut_stay_and_longer_ones_are_cut_at_a_line() {
        let notice = "\n\nThe notes are cut here.\n";
        assert_eq!(cut_notes("short\n", notice), "short\n");
        let exact = "x".repeat(NOTES_CUT);
        assert_eq!(cut_notes(&exact, notice), exact);
        // Lines of ten characters, each with a character of two bytes, past the cut and below the
        // limit of GitHub.
        let line = "é23456789\n";
        let body = line.repeat(NOTES_CUT / 10 + 5);
        assert!(body.chars().count() < NOTES_LIMIT);
        let cut = cut_notes(&body, notice);
        assert!(cut.chars().count() <= NOTES_CUT, "{}", cut.chars().count());
        assert!(cut.ends_with(notice));
        let kept = cut.strip_suffix(notice).expect("the notice");
        assert!(kept.ends_with('\n'));
        assert!(kept.split_inclusive('\n').all(|found| found == line));
        // As many whole lines as the room allows.
        let room = NOTES_CUT - notice.chars().count();
        assert_eq!(kept.chars().count(), room / 10 * 10);
        // A first line longer than the room keeps nothing of it, and never splits a character.
        let long = "é".repeat(NOTES_CUT + 1);
        assert_eq!(cut_notes(&long, notice), notice);
    }

    #[test]
    fn an_upload_url_is_checked_and_its_name_encoded() {
        let template =
            "https://uploads.github.com/repos/bitcldr/tadoru/releases/5/assets{?name,label}";
        let found = upload_url(
            template,
            "bitcldr/tadoru",
            id(5),
            "tadoru-0.1.0-alpha.1-linux-amd64.tar.gz",
        );
        assert_eq!(
            found.ok().as_deref(),
            Some(
                "https://uploads.github.com/repos/bitcldr/tadoru/releases/5/assets?name=tadoru-0.1.0-alpha.1-linux-amd64.tar.gz"
            )
        );
        let found = upload_url(template, "bitcldr/tadoru", id(5), "a b&c=d+é");
        assert_eq!(
            found.ok().as_deref(),
            Some(
                "https://uploads.github.com/repos/bitcldr/tadoru/releases/5/assets?name=a%20b%26c%3Dd%2B%C3%A9"
            )
        );
        for bad in [
            "http://uploads.github.com/repos/bitcldr/tadoru/releases/5/assets{?name,label}",
            "https://uploads.example.com/repos/bitcldr/tadoru/releases/5/assets{?name,label}",
            "https://uploads.github.com.example.com/repos/bitcldr/tadoru/releases/5/assets",
            "https://uploads.github.com/repos/other/tadoru/releases/5/assets{?name,label}",
            "https://uploads.github.com/repos/bitcldr/tadoru/releases/6/assets{?name,label}",
            "https://uploads.github.com/repos/bitcldr/tadoru/releases/5/assets?name=x",
            "",
        ] {
            let found = upload_url(bad, "bitcldr/tadoru", id(5), "SHA256SUMS");
            assert!(
                matches!(found, Err(Error::UploadUrl { .. })),
                "{bad}: {found:?}"
            );
        }
    }

    #[test]
    fn a_hint_names_the_workflows_permission_and_an_immutable_tag() {
        assert!(
            hint(
                "HTTP 403: refusing to allow a GitHub App to create or update workflow",
                "v1"
            )
            .contains("workflows permission")
        );
        assert!(
            hint("HTTP 422: tag_name was used by an immutable release", "v1")
                .contains("immutable release")
        );
        assert_eq!(hint("HTTP 422: Validation Failed", "v1"), "");
    }
}
