//! `plan.json`: what the plan job decided, handed to the later jobs of the same run. The build job
//! compares it with its checkout. The publish job, which has no checkout, compares it with the copy
//! in the payload and with the helper that runs, which must be the helper that wrote it.

use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::event::Sha;
use crate::gate;

/// The name of the copy that the payload holds.
pub const PAYLOAD_COPY: &str = "plan.json";

/// What started the run, as the plan records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A run by hand on main: it builds and tests the payload, and never publishes it.
    Test,
    /// A pushed tag: the release of that tag.
    Tag,
}

impl Kind {
    /// The name in plan.json and in the `kind` output.
    pub fn name(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Tag => "tag",
        }
    }
}

/// The identity of one release, as the plan job decided it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// The source commit.
    pub sha: Sha,
    pub kind: Kind,
    /// The tag of the release, `v` and the version. A tag run releases its own tag. A test build
    /// names the tag that a release of its version would have, and makes no tag.
    pub tag: String,
    /// The version, which the binary, the archives and the image carry: the Cargo version.
    pub version: String,
    /// The version of Cargo.toml at the source commit.
    pub cargo_version: String,
    pub image: String,
    /// The tag where the notes start, none for the whole history.
    pub notes_from: Option<String>,
    /// `GITHUB_RUN_ID`, which a re-run keeps.
    pub run_id: u64,
    /// `GITHUB_RUN_NUMBER`, which a re-run keeps.
    pub run_number: u64,
    /// The SHA-256 of the helper binary that wrote the plan, in lower-case hexadecimal.
    pub helper_sha256: String,
    /// Whether the release has a macOS archive. The plan decides it once, so every later job
    /// builds and checks the same set of archives.
    pub macos: bool,
}

/// Whether a release has a macOS archive: the repository is public, and the variable
/// `MACOS_RELEASES` of the repository is `true`, byte for byte. Without the variable, a release has
/// the Linux archives alone.
pub fn macos(public: bool, variable: Option<&str>) -> bool {
    public && variable == Some("true")
}

impl Plan {
    /// Writes the plan to `path`, which must lie outside the checkout whose top level is `top`:
    /// generated files stay in the temporary directory of the runner. It decides before it creates
    /// any directory, never follows a link at `path`, and writes a new file that it then renames
    /// onto `path`. The check guards against a mistaken path, not against a hostile process on the
    /// runner: one that can swap a directory between the check and the write can already write to
    /// the checkout itself.
    pub fn write(&self, path: &Path, top: &Path) -> Result<(), Error> {
        let refused = || Error::PlanInSource {
            path: path.to_owned(),
        };
        if inside(path, top)? {
            return Err(refused());
        }
        if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(Error::PlanSymlink {
                path: path.to_owned(),
            });
        }
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(refused());
        };
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        std::fs::create_dir_all(parent).map_err(|error| file_error(parent, error))?;
        let mut text = serde_json::to_string_pretty(self).map_err(|source| Error::PlanJson {
            path: path.to_owned(),
            source,
        })?;
        text.push('\n');
        let mut temporary = name.to_owned();
        temporary.push(format!(".{}.new", std::process::id()));
        let temporary = parent.join(temporary);
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .and_then(|()| std::fs::rename(&temporary, path));
        written.map_err(|error| {
            let _ = std::fs::remove_file(&temporary);
            file_error(path, error)
        })
    }

    /// Reads a plan, and gives its bytes too, for the comparison with a copy.
    pub fn read(path: &Path) -> Result<(Self, Vec<u8>), Error> {
        let bytes = std::fs::read(path).map_err(|error| file_error(path, error))?;
        let plan = serde_json::from_slice(&bytes).map_err(|source| Error::PlanJson {
            path: path.to_owned(),
            source,
        })?;
        Ok((plan, bytes))
    }

    /// The version and tag follow from the Cargo version, as `release plan` derives them, for
    /// both kinds.
    pub fn check_version(&self) -> Result<(), Error> {
        let expected = gate::release_version(&self.cargo_version)?;
        if self.version != expected.to_string() {
            return Err(Error::PlanOtherVersion {
                plan: self.version.clone(),
                expected: expected.to_string(),
            });
        }
        if self.tag != format!("v{expected}") {
            return Err(Error::PlanOtherTag {
                plan: self.tag.clone(),
                expected: format!("v{expected}"),
            });
        }
        Ok(())
    }

    /// The plan is of the event of this run: a tag run of its tag, or a test build of a run by
    /// hand.
    pub fn check_event(&self, event_name: &str, git_ref: &str) -> Result<(), Error> {
        let matches = match event_name {
            "push" => {
                self.kind == Kind::Tag && git_ref.strip_prefix("refs/tags/") == Some(&self.tag)
            }
            "workflow_dispatch" => self.kind == Kind::Test,
            other => {
                return Err(Error::UnknownEvent {
                    name: other.to_owned(),
                });
            }
        };
        if !matches {
            return Err(Error::PlanOtherEvent {
                kind: self.kind.name(),
                tag: self.tag.clone(),
                event: event_name.to_owned(),
                git_ref: git_ref.to_owned(),
            });
        }
        Ok(())
    }

    /// The image is the one of the repository of this run.
    pub fn check_image(&self, image: &str) -> Result<(), Error> {
        if self.image != image {
            return Err(Error::PlanOtherImage {
                plan: self.image.clone(),
                expected: image.to_owned(),
            });
        }
        Ok(())
    }

    /// The checkout is at the planned commit.
    pub fn check_head(&self, head: &str) -> Result<(), Error> {
        if head != self.sha.as_str() {
            return Err(Error::PlanOtherCommit {
                plan: self.sha.as_str().to_owned(),
                head: head.to_owned(),
            });
        }
        Ok(())
    }

    /// Cargo.toml of the checkout declares the planned Cargo version.
    pub fn check_cargo(&self, declared: &str) -> Result<(), Error> {
        if declared != self.cargo_version {
            return Err(Error::PlanOtherCargo {
                plan: self.cargo_version.clone(),
                declared: declared.to_owned(),
            });
        }
        Ok(())
    }

    /// The plan is of this run. A re-run keeps both numbers.
    pub fn check_run(&self, run_id: u64, run_number: u64) -> Result<(), Error> {
        if (run_id, run_number) != (self.run_id, self.run_number) {
            return Err(Error::PlanOtherRun {
                plan: format!("{} (number {})", self.run_id, self.run_number),
                run: format!("{run_id} (number {run_number})"),
            });
        }
        Ok(())
    }

    /// The helper that runs is the one that wrote the plan.
    pub fn check_helper(&self, running: &str) -> Result<(), Error> {
        if running != self.helper_sha256 {
            return Err(Error::PlanOtherHelper {
                plan: self.helper_sha256.clone(),
                running: running.to_owned(),
            });
        }
        Ok(())
    }
}

/// The copy of the plan in the payload is another file, and the plan byte for byte.
pub fn check_copy(plan: &[u8], plan_path: &Path, copy_path: &Path) -> Result<(), Error> {
    let canonical =
        |path: &Path| std::fs::canonicalize(path).map_err(|error| file_error(path, error));
    if canonical(plan_path)? == canonical(copy_path)? {
        return Err(Error::PlanCopySame {
            path: copy_path.to_owned(),
        });
    }
    let copy = std::fs::read(copy_path).map_err(|error| file_error(copy_path, error))?;
    if copy != plan {
        return Err(Error::PlanCopyDiffers {
            path: copy_path.to_owned(),
        });
    }
    Ok(())
}

/// The path of the binary that runs, and its SHA-256 in lower-case hexadecimal.
pub fn helper() -> Result<(PathBuf, String), Error> {
    let path = std::env::current_exe().map_err(|error| file_error(Path::new("helper"), error))?;
    let bytes = std::fs::read(&path).map_err(|error| file_error(&path, error))?;
    Ok((path, format!("{:x}", Sha256::digest(bytes))))
}

/// A run number or run ID of GitHub, written as GitHub writes it: digits, no sign, no leading 0.
pub fn number(name: &'static str, value: &str) -> Result<u64, Error> {
    match value.parse::<u64>() {
        Ok(number) if number.to_string() == value => Ok(number),
        _ => Err(Error::BadNumber {
            name,
            value: value.to_owned(),
        }),
    }
}

/// Whether `path` lands inside the checkout whose top level is `top`, through any link or `..`.
pub fn inside(path: &Path, top: &Path) -> Result<bool, Error> {
    Ok(resolve(path)?.starts_with(top))
}

/// Where `path` lands: its longest existing ancestor with every link and `..` resolved, then the
/// rest, which may hold names alone.
fn resolve(path: &Path) -> Result<PathBuf, Error> {
    let absolute = std::path::absolute(path).map_err(|error| file_error(path, error))?;
    for ancestor in absolute.ancestors() {
        let Ok(found) = std::fs::canonicalize(ancestor) else {
            continue;
        };
        let rest = absolute.strip_prefix(ancestor).unwrap_or(Path::new(""));
        if rest
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err(Error::PlanPath {
                path: path.to_owned(),
            });
        }
        return Ok(found.join(rest));
    }
    Err(Error::PlanPath {
        path: path.to_owned(),
    })
}

fn file_error(path: &Path, source: std::io::Error) -> Error {
    Error::PlanFile {
        path: PathBuf::from(path),
        source,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn planned() -> Plan {
        Plan {
            sha: Sha::read("sha", &"0".repeat(40)).expect("sha"),
            kind: Kind::Test,
            tag: "v1.0.0-alpha.1".to_owned(),
            version: "1.0.0-alpha.1".to_owned(),
            cargo_version: "1.0.0-alpha.1".to_owned(),
            image: "ghcr.io/o/tadoru".to_owned(),
            notes_from: None,
            run_id: 1,
            run_number: 1,
            helper_sha256: "0".repeat(64),
            macos: false,
        }
    }

    #[test]
    fn a_release_has_a_macos_archive_where_the_repository_is_public_and_the_variable_is_true() {
        assert!(macos(true, Some("true")));
        for (public, variable) in [
            (false, Some("true")),
            (true, None),
            (true, Some("")),
            (true, Some("false")),
            (true, Some("True")),
            (true, Some("true ")),
        ] {
            assert!(!macos(public, variable), "{public} {variable:?}");
        }
    }

    /// A plan of a helper from before the field says nothing about macOS, so it is refused.
    #[test]
    fn a_plan_that_does_not_say_whether_it_has_macos_is_refused() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("plan.json");
        let text = serde_json::to_string_pretty(&planned()).expect("text");
        std::fs::write(&path, &text).expect("plan");
        assert!(Plan::read(&path).is_ok());
        let cut = text.replace(",\n  \"macos\": false", "");
        assert_ne!(cut, text);
        std::fs::write(&path, cut).expect("plan");
        assert!(matches!(Plan::read(&path), Err(Error::PlanJson { .. })));
    }

    /// A temporary directory with a checkout `source` that holds `Cargo.toml`, and its top level.
    fn checkout() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("temporary directory");
        let source = dir.path().join("source");
        std::fs::create_dir_all(source.join("sub")).expect("source");
        std::fs::write(source.join("Cargo.toml"), "manifest").expect("manifest");
        let top = std::fs::canonicalize(&source).expect("top");
        (dir, top)
    }

    #[test]
    fn a_plan_inside_the_checkout_is_refused_before_any_directory_is_made() {
        let (dir, top) = checkout();
        let source = dir.path().join("source");
        for inside in [
            source.join("a/b/plan.json"),
            source.join("sub/../plan.json"),
            dir.path().join("source/../source/sub/plan.json"),
        ] {
            let found = planned().write(&inside, &top);
            assert!(
                matches!(found, Err(Error::PlanInSource { .. })),
                "{inside:?}"
            );
        }
        assert!(!source.join("a").exists(), "a directory was made");
        let missing = dir.path().join("none/../plan.json");
        assert!(matches!(
            planned().write(&missing, &top),
            Err(Error::PlanPath { .. })
        ));
    }

    #[test]
    fn a_link_at_the_plan_path_or_above_it_is_refused() {
        let (dir, top) = checkout();
        let source = dir.path().join("source");
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(source.join("Cargo.toml"), &link).expect("link");
        let found = planned().write(&link, &top);
        assert!(matches!(found, Err(Error::PlanInSource { .. })));
        let outside = dir.path().join("outside.json");
        std::fs::write(&outside, "outside").expect("outside");
        let out_link = dir.path().join("out-link.json");
        std::os::unix::fs::symlink(&outside, &out_link).expect("link");
        let found = planned().write(&out_link, &top);
        assert!(matches!(found, Err(Error::PlanSymlink { .. })));
        let parent = dir.path().join("parent");
        std::os::unix::fs::symlink(&source, &parent).expect("link");
        let found = planned().write(&parent.join("plan.json"), &top);
        assert!(matches!(found, Err(Error::PlanInSource { .. })));
        let manifest = std::fs::read(source.join("Cargo.toml")).expect("manifest");
        assert_eq!(manifest, b"manifest");
        assert_eq!(std::fs::read(&outside).expect("outside"), b"outside");
    }

    #[test]
    fn a_plan_outside_the_checkout_is_written_and_read_back() {
        let (dir, top) = checkout();
        let outside = dir.path().join("out/plan.json");
        planned().write(&outside, &top).expect("outside");
        // A second write replaces the first.
        planned().write(&outside, &top).expect("again");
        assert_eq!(Plan::read(&outside).expect("read").0, planned());
        let names = std::fs::read_dir(dir.path().join("out"))
            .expect("out")
            .count();
        assert_eq!(names, 1, "no temporary file is left");
    }

    #[test]
    fn a_run_number_is_written_as_github_writes_it() {
        assert!(matches!(number("N", "42"), Ok(42)));
        for bad in ["+42", "042", " 42", "42 ", "", "-1", "4.2"] {
            assert!(
                matches!(number("N", bad), Err(Error::BadNumber { value, .. }) if value == bad),
                "{bad:?}"
            );
        }
    }
}
