//! The check of the two provenance statements that the attestation steps of `publish` make, before
//! the final stage. Each step writes a Sigstore bundle. This reads the in-toto statement inside
//! its DSSE envelope, and holds it to the release: its subjects are exactly the expected names and
//! SHA-256 digests, and it names the planned commit, the tag of the run and the release workflow.
//!
//! It reads the bundle that the action wrote in this job, checks no signature of it, and asks
//! GitHub nothing. So it proves that this bundle names the bytes and the commit of this release, and
//! no others. It does not prove that GitHub keeps it. A user checks the signature and what GitHub
//! keeps with `gh attestation verify`.

use std::io::Read;
use std::path::Path;

use base64::Engine;
use serde_json::Value;

use crate::build::{self, Target};
use crate::error::Error;
use crate::payload;
use crate::plan::{Kind, Plan};
use crate::publication::{Digest, Expected};

/// The most bytes of one bundle file, far above a statement of a few subjects.
const MAX_BUNDLE: u64 = 4 << 20;

/// The media types of the Sigstore bundles that hold a DSSE envelope: versions 0.2 and 0.3, in the
/// older form and in the form of version 0.3.
const BUNDLE_TYPES: [&str; 3] = [
    "application/vnd.dev.sigstore.bundle+json;version=0.2",
    "application/vnd.dev.sigstore.bundle.v0.3+json",
    "application/vnd.dev.sigstore.bundle+json;version=0.3",
];

/// The type of the envelope payload of an in-toto statement.
const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// The type of an in-toto statement, version 1.
const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// The predicate of build provenance, SLSA version 1.
const PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";

/// The workflow file that publishes a release.
pub const WORKFLOW: &str = ".github/workflows/release.yml";

/// One subject: a name, and the SHA-256 of its bytes in lower-case hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Subject {
    pub name: String,
    pub sha256: String,
}

/// What a statement of this release must name.
pub struct Want<'w> {
    /// The subjects, in any order.
    pub subjects: Vec<Subject>,
    /// The planned commit.
    pub commit: &'w str,
    /// The tag of the run, `refs/tags/v<version>`.
    pub git_ref: String,
    /// `https://github.com/<owner>/<name>`.
    pub repository: String,
}

/// The files that the statement of the files names: each archive of the release, with the one of
/// macOS where `macos` says so, the install script, the file of the image digest and `SHA256SUMS`.
/// This list is its own: an asset of the publication that is no build output, such as a signature,
/// is in no statement.
pub fn provenance_files(version: &str, macos: bool) -> Vec<String> {
    let mut names: Vec<String> = Target::all(macos)
        .into_iter()
        .map(|target| target.archive(version))
        .collect();
    let files = [build::SCRIPT, payload::IMAGE_DIGEST, payload::SUMS];
    names.extend(files.map(str::to_owned));
    names
}

/// The two bundles that the attestation steps wrote, each by its own name, so a call cannot swap
/// them by their order.
pub struct Bundles<'b> {
    pub files: &'b Path,
    pub image: &'b Path,
}

/// What the two statements of the release of `plan` must name. The statement of the files names
/// each file of `provenance_files`, with its digest of `expected`. The statement of the image names
/// the image of the plan by the digest of its index. `repository` is `owner/name`.
pub fn wants<'p>(
    plan: &'p Plan,
    expected: &Expected,
    repository: &str,
) -> Result<[Want<'p>; 2], Error> {
    let want = |subjects| Want {
        subjects,
        commit: plan.sha.as_str(),
        git_ref: format!("refs/tags/{}", plan.tag),
        repository: format!("https://github.com/{repository}"),
    };
    let mut files = Vec::new();
    for name in provenance_files(&plan.version, plan.macos) {
        let asset = expected.assets().iter().find(|asset| asset.name == name);
        let Some(asset) = asset else {
            return Err(Error::ExpectedAssets {
                detail: format!("the release has no asset {name} for its statement"),
            });
        };
        files.push(Subject {
            name,
            sha256: hex(&asset.digest),
        });
    }
    let image = vec![Subject {
        name: plan.image.clone(),
        sha256: hex(expected.image()),
    }];
    Ok([want(files), want(image)])
}

/// `release check-statements` once check-plan passed: the plan of a tag run, the subjects of the
/// release from the payload in `dir`, whose `SHA256SUMS` has the SHA-256 `sums`, and each bundle
/// held to its own statement. It gives the subjects of the files, then of the image.
pub fn check_release<'p>(
    plan: &'p Plan,
    dir: &Path,
    sums: &str,
    image_digest: &str,
    repository: &str,
    bundles: &Bundles<'_>,
) -> Result<[(Want<'p>, Vec<Subject>); 2], Error> {
    // A test build is never published, so it has no statement to check.
    if plan.kind != Kind::Tag {
        return Err(Error::PublishTest {
            version: plan.version.clone(),
        });
    }
    let digest = Digest::try_from(image_digest.to_owned())?;
    let expected = payload::expected(dir, &plan.version, plan.macos, sums, digest)?;
    check_bundles(plan, &expected, repository, bundles)
}

/// Each bundle held to its own statement of the release of `plan`, whose bytes are `expected`. The
/// final stage of the publication calls it with the bytes that it is about to publish.
pub fn check_bundles<'p>(
    plan: &'p Plan,
    expected: &Expected,
    repository: &str,
    bundles: &Bundles<'_>,
) -> Result<[(Want<'p>, Vec<Subject>); 2], Error> {
    let [files, image] = wants(plan, expected, repository)?;
    let found_files = check_file(bundles.files, &files)?;
    let found_image = check_file(bundles.image, &image)?;
    Ok([(files, found_files), (image, found_image)])
}

/// The hexadecimal digits of a digest `sha256:<hex>`.
fn hex(digest: &Digest) -> String {
    let text = digest.to_string();
    text.strip_prefix("sha256:").unwrap_or(&text).to_owned()
}

/// Checks the bundle file at `path` against `want`, and gives its subjects in the order of their
/// names.
pub fn check_file(path: &Path, want: &Want<'_>) -> Result<Vec<Subject>, Error> {
    let bytes = read(path)?;
    check(&bytes, want).map_err(|detail| Error::Statement {
        path: path.to_owned(),
        detail,
    })
}

/// Checks the text of one bundle against `want`. The text is one JSON object, or JSON lines
/// that hold exactly one.
pub fn check(bytes: &[u8], want: &Want<'_>) -> Result<Vec<Subject>, String> {
    let mut values = serde_json::Deserializer::from_slice(bytes).into_iter::<Value>();
    let bundle = match values.next() {
        Some(Ok(bundle)) => bundle,
        Some(Err(error)) => return Err(format!("it is not JSON: {error}")),
        None => return Err("it is empty".to_owned()),
    };
    match values.next() {
        None => {}
        Some(Ok(_)) => return Err("it holds more than one bundle".to_owned()),
        Some(Err(error)) => return Err(format!("it is not JSON after its first bundle: {error}")),
    }
    let media = text(&bundle["mediaType"], "mediaType")?;
    if !BUNDLE_TYPES.contains(&media) {
        return Err(format!(
            "its media type is {media:?}, not one of the Sigstore bundles {BUNDLE_TYPES:?}"
        ));
    }
    if bundle["verificationMaterial"]
        .as_object()
        .is_none_or(serde_json::Map::is_empty)
    {
        return Err("it holds no verificationMaterial".to_owned());
    }
    let envelope = &bundle["dsseEnvelope"];
    let signed = envelope["signatures"].as_array().is_some_and(|signatures| {
        !signatures.is_empty()
            && signatures
                .iter()
                .all(|signature| signature["sig"].as_str().is_some_and(|sig| !sig.is_empty()))
    });
    if !signed {
        return Err("its envelope holds no signature".to_owned());
    }
    let payload_type = text(&envelope["payloadType"], "dsseEnvelope.payloadType")?;
    if payload_type != PAYLOAD_TYPE {
        return Err(format!(
            "its envelope holds {payload_type:?}, not {PAYLOAD_TYPE:?}"
        ));
    }
    let payload = text(&envelope["payload"], "dsseEnvelope.payload")?;
    let payload = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .map_err(|error| format!("its envelope payload is not base64: {error}"))?;
    let statement: Value = serde_json::from_slice(&payload)
        .map_err(|error| format!("its statement is not JSON: {error}"))?;
    let kind = text(&statement["_type"], "_type")?;
    if kind != STATEMENT_TYPE {
        return Err(format!(
            "its statement is of the type {kind:?}, not {STATEMENT_TYPE:?}"
        ));
    }
    let predicate = text(&statement["predicateType"], "predicateType")?;
    if predicate != PREDICATE_TYPE {
        return Err(format!(
            "its predicate is {predicate:?}, not {PREDICATE_TYPE:?}"
        ));
    }
    let found = subjects(&statement["subject"])?;
    let mut wanted = want.subjects.clone();
    wanted.sort();
    if found != wanted {
        return Err(format!(
            "its subjects are {}, and this release has {}",
            list(&found),
            list(&wanted)
        ));
    }
    let definition = &statement["predicate"]["buildDefinition"];
    let workflow = &definition["externalParameters"]["workflow"];
    for (field, value, expected) in [
        ("ref", &workflow["ref"], want.git_ref.as_str()),
        (
            "repository",
            &workflow["repository"],
            want.repository.as_str(),
        ),
        ("path", &workflow["path"], WORKFLOW),
    ] {
        let value = text(value, "the workflow")?;
        if value != expected {
            return Err(format!(
                "its workflow {field} is {value:?}, and this run is of {expected:?}"
            ));
        }
    }
    let Some(dependencies) = definition["resolvedDependencies"].as_array() else {
        return Err("it names no resolvedDependencies".to_owned());
    };
    let Some(source) = dependencies.first() else {
        return Err("its resolvedDependencies are empty".to_owned());
    };
    // The source and its commit together: the commit of the plan, at the tag of the run, of this
    // repository.
    let uri = text(&source["uri"], "the URI of its source")?;
    let wanted_uri = format!("git+{}@{}", want.repository, want.git_ref);
    if uri != wanted_uri {
        return Err(format!(
            "its source is {uri:?}, and this run is of {wanted_uri:?}"
        ));
    }
    let commit = text(&source["digest"]["gitCommit"], "the commit of its source")?;
    if commit != want.commit {
        return Err(format!(
            "it names the commit {commit}, and this run releases {}",
            want.commit
        ));
    }
    Ok(found)
}

/// The subjects of a statement, in the order of their names. Each has a name and a SHA-256 digest
/// alone, and no name comes twice.
fn subjects(value: &Value) -> Result<Vec<Subject>, String> {
    let Some(items) = value.as_array() else {
        return Err("its statement has no list of subjects".to_owned());
    };
    let mut found = Vec::with_capacity(items.len());
    for item in items {
        let name = text(&item["name"], "the name of a subject")?.to_owned();
        let digest = item["digest"].as_object();
        let sha256 = match digest.map(|digest| (digest.len(), digest.get("sha256"))) {
            Some((1, Some(Value::String(hex)))) => hex.clone(),
            _ => {
                return Err(format!("the subject {name:?} has no single SHA-256 digest"));
            }
        };
        if sha256.len() != 64
            || !sha256
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(format!(
                "the subject {name:?} has the digest {sha256:?}, which is not 64 lower-case hexadecimal digits"
            ));
        }
        found.push(Subject { name, sha256 });
    }
    found.sort();
    if let Some(pair) = found.windows(2).find(|pair| pair[0].name == pair[1].name) {
        return Err(format!("the subject {:?} comes twice", pair[0].name));
    }
    Ok(found)
}

fn text<'v>(value: &'v Value, what: &str) -> Result<&'v str, String> {
    value
        .as_str()
        .ok_or_else(|| format!("{what} is missing or not a string"))
}

fn list(subjects: &[Subject]) -> String {
    let names: Vec<String> = subjects
        .iter()
        .map(|subject| format!("{} sha256:{}", subject.name, subject.sha256))
        .collect();
    format!("[{}]", names.join(", "))
}

/// The bytes of the bundle at `path`, opened without following a link or waiting on a pipe.
fn read(path: &Path) -> Result<Vec<u8>, Error> {
    use rustix::fs::{Mode, OFlags};
    let not_file = || Error::StatementNotFile {
        path: path.to_owned(),
    };
    let file_error = |source| Error::StatementFile {
        path: path.to_owned(),
        source,
    };
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::MLINK) => return Err(not_file()),
        Err(errno) => return Err(file_error(errno.into())),
    };
    let file = std::fs::File::from(fd);
    let meta = file.metadata().map_err(file_error)?;
    if !meta.is_file() || meta.len() > MAX_BUNDLE {
        return Err(not_file());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BUNDLE + 1)
        .read_to_end(&mut bytes)
        .map_err(file_error)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_BUNDLE) {
        return Err(not_file());
    }
    Ok(bytes)
}

/// Bundles for the tests of this module and of the publication.
#[cfg(test)]
#[allow(clippy::expect_used)]
pub mod testing {
    use serde_json::json;

    use super::*;

    /// The statement of `want`, in the form of the provenance of GitHub.
    pub fn statement(want: &Want<'_>) -> Value {
        let subjects: Vec<Value> = want
            .subjects
            .iter()
            .map(|subject| json!({ "name": subject.name, "digest": { "sha256": subject.sha256 } }))
            .collect();
        json!({
            "_type": STATEMENT_TYPE,
            "subject": subjects,
            "predicateType": PREDICATE_TYPE,
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://actions.github.io/buildtypes/workflow/v1",
                    "externalParameters": { "workflow": {
                        "ref": want.git_ref,
                        "repository": want.repository,
                        "path": WORKFLOW,
                    } },
                    "resolvedDependencies": [{
                        "uri": format!("git+{}@{}", want.repository, want.git_ref),
                        "digest": { "gitCommit": want.commit },
                    }],
                },
                "runDetails": { "builder": {
                    "id": format!("{}/{WORKFLOW}@{}", want.repository, want.git_ref),
                } },
            },
        })
    }

    /// A bundle whose envelope holds `statement`.
    pub fn bundle(statement: &Value) -> Vec<u8> {
        let payload = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(statement).expect("json"));
        serde_json::to_vec(&json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": { "certificate": { "rawBytes": "MIIB" }, "tlogEntries": [] },
            "dsseEnvelope": { "payload": payload, "payloadType": PAYLOAD_TYPE,
                "signatures": [{ "sig": "MEUCIQ" }] },
        }))
        .expect("json")
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::testing::bundle;
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn hex(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    fn subject(name: &str, c: char) -> Subject {
        Subject {
            name: name.to_owned(),
            sha256: hex(c),
        }
    }

    fn want() -> Want<'static> {
        Want {
            subjects: vec![
                subject("tadoru-0.2.0-linux-amd64.tar.gz", 'a'),
                subject("tadoru-0.2.0-linux-arm64.tar.gz", 'b'),
                subject("tadoru-install.sh", 'd'),
                subject("tadoru-image-digest.txt", '7'),
                subject("SHA256SUMS", 'c'),
            ],
            commit: SHA,
            git_ref: "refs/tags/v0.2.0".to_owned(),
            repository: "https://github.com/bitcldr/tadoru".to_owned(),
        }
    }

    /// The statement of `subjects`, in the form of the provenance of GitHub.
    fn statement(subjects: &[Subject]) -> Value {
        testing::statement(&Want {
            subjects: subjects.to_vec(),
            ..want()
        })
    }

    fn refused(bytes: &[u8], says: &str) {
        match check(bytes, &want()) {
            Err(detail) => assert!(detail.contains(says), "{detail:?} does not say {says:?}"),
            Ok(found) => panic!("passed with {found:?}, and must refuse: {says}"),
        }
    }

    #[test]
    fn the_statement_of_the_release_passes_in_any_order_and_as_json_lines() {
        let mut subjects = want().subjects;
        subjects.reverse();
        let bytes = bundle(&statement(&subjects));
        let found = check(&bytes, &want()).expect("the statement of the release");
        let mut sorted = want().subjects;
        sorted.sort();
        assert_eq!(found, sorted);
        let mut line = bytes.clone();
        line.push(b'\n');
        assert!(check(&line, &want()).is_ok(), "one JSON line");
        // Each media type of a bundle that the check takes, written here and not read from the
        // constant, so a type that goes from the constant fails here.
        for media in [
            "application/vnd.dev.sigstore.bundle+json;version=0.2",
            "application/vnd.dev.sigstore.bundle.v0.3+json",
            "application/vnd.dev.sigstore.bundle+json;version=0.3",
        ] {
            let mut each: Value = serde_json::from_slice(&bytes).expect("json");
            each["mediaType"] = json!(media);
            assert!(
                check(&serde_json::to_vec(&each).expect("json"), &want()).is_ok(),
                "{media}"
            );
        }
    }

    #[test]
    fn a_subject_missing_more_or_of_other_bytes_is_refused() {
        let all = want().subjects;
        refused(&bundle(&statement(&all[1..])), "its subjects are");
        let mut more = all.clone();
        more.push(subject("plan.json", 'e'));
        refused(&bundle(&statement(&more)), "its subjects are");
        // The same names with one digest of other bytes: a compare of the names alone passes it.
        let mut other = all.clone();
        other[0].sha256 = hex('f');
        refused(&bundle(&statement(&other)), "its subjects are");
        let mut twice = all.clone();
        twice.push(all[0].clone());
        refused(&bundle(&statement(&twice)), "comes twice");
    }

    #[test]
    fn a_digest_that_is_not_one_sha_256_is_refused() {
        let mut value = statement(&want().subjects);
        value["subject"][0]["digest"]["sha512"] = json!(hex('a'));
        refused(&bundle(&value), "no single SHA-256 digest");
        let mut value = statement(&want().subjects);
        value["subject"][0]["digest"] = json!({ "sha256": "A".repeat(64) });
        refused(&bundle(&value), "not 64 lower-case");
    }

    #[test]
    fn another_commit_ref_repository_or_workflow_is_refused() {
        let base = statement(&want().subjects);
        let dependency = "/predicate/buildDefinition/resolvedDependencies/0/digest/gitCommit";
        let workflow = "/predicate/buildDefinition/externalParameters/workflow";
        for (pointer, value, says) in [
            (
                dependency.to_owned(),
                "1123456789abcdef0123456789abcdef01234567",
                "names the commit",
            ),
            (
                format!("{workflow}/ref"),
                "refs/tags/v0.2.1",
                "workflow ref",
            ),
            (
                format!("{workflow}/repository"),
                "https://github.com/other/tadoru",
                "workflow repository",
            ),
            (
                format!("{workflow}/path"),
                ".github/workflows/ci.yml",
                "workflow path",
            ),
        ] {
            let mut changed = base.clone();
            *changed.pointer_mut(&pointer).expect("the field") = json!(value);
            refused(&bundle(&changed), says);
        }
        let mut none = base.clone();
        none["predicate"]["buildDefinition"]["resolvedDependencies"] = json!([]);
        refused(&bundle(&none), "are empty");
    }

    #[test]
    fn a_bundle_without_its_outer_fields_is_refused() {
        let good: Value =
            serde_json::from_slice(&bundle(&statement(&want().subjects))).expect("json");
        for (pointer, value, says) in [
            (
                "/mediaType",
                json!("application/json"),
                "not one of the Sigstore bundles",
            ),
            (
                "/mediaType",
                json!("application/vnd.dev.sigstore.bundle.v+json"),
                "not one of the Sigstore bundles",
            ),
            (
                "/mediaType",
                json!("application/vnd.dev.sigstore.bundle.v0.3+json;x"),
                "not one of the Sigstore bundles",
            ),
            (
                "/mediaType",
                json!("application/vnd.dev.sigstore.bundle.v..+json"),
                "not one of the Sigstore bundles",
            ),
            (
                "/mediaType",
                json!("application/vnd.dev.sigstore.bundle.v9.9+json"),
                "not one of the Sigstore bundles",
            ),
            (
                "/verificationMaterial",
                json!({}),
                "no verificationMaterial",
            ),
            (
                "/verificationMaterial",
                json!(null),
                "no verificationMaterial",
            ),
            ("/dsseEnvelope/signatures", json!([]), "no signature"),
            (
                "/dsseEnvelope/signatures",
                json!([{ "sig": "" }]),
                "no signature",
            ),
        ] {
            let mut changed = good.clone();
            *changed.pointer_mut(pointer).expect("the field") = value;
            refused(&serde_json::to_vec(&changed).expect("json"), says);
        }
    }

    #[test]
    fn a_source_of_another_repository_or_ref_is_refused_with_the_right_commit() {
        let uri = "/predicate/buildDefinition/resolvedDependencies/0/uri";
        for other in [
            "git+https://github.com/other/tadoru@refs/tags/v0.2.0",
            "git+https://github.com/bitcldr/tadoru@refs/heads/main",
            "git+https://github.com/bitcldr/tadoru@refs/tags/v0.2.1",
        ] {
            let mut changed = statement(&want().subjects);
            *changed.pointer_mut(uri).expect("the uri") = json!(other);
            refused(&bundle(&changed), "its source is");
        }
    }

    #[test]
    fn another_type_or_a_bundle_of_another_form_is_refused() {
        let mut value = statement(&want().subjects);
        value["predicateType"] = json!("https://slsa.dev/provenance/v0.2");
        refused(&bundle(&value), "its predicate is");
        let mut value = statement(&want().subjects);
        value["_type"] = json!("https://in-toto.io/Statement/v0.1");
        refused(&bundle(&value), "of the type");
        let mut wrapped: Value =
            serde_json::from_slice(&bundle(&statement(&want().subjects))).expect("json");
        wrapped["dsseEnvelope"]["payload"] = json!("not base64 !");
        refused(&serde_json::to_vec(&wrapped).expect("json"), "not base64");
        wrapped["dsseEnvelope"]["payloadType"] = json!("text/plain");
        refused(
            &serde_json::to_vec(&wrapped).expect("json"),
            "its envelope holds",
        );
        refused(b"", "it is empty");
        refused(b"{", "not JSON");
        let one = bundle(&statement(&want().subjects));
        let mut two = one.clone();
        two.push(b'\n');
        two.extend_from_slice(&one);
        refused(&two, "more than one bundle");
    }

    /// The plan of a tag run of version 0.2.0, of the commit `SHA`.
    fn tag_plan() -> Plan {
        Plan {
            sha: crate::event::Sha::read("sha", SHA).expect("sha"),
            kind: Kind::Tag,
            tag: "v0.2.0".to_owned(),
            version: "0.2.0".to_owned(),
            cargo_version: "0.2.0".to_owned(),
            image: "ghcr.io/bitcldr/tadoru".to_owned(),
            notes_from: None,
            run_id: 1,
            run_number: 1,
            helper_sha256: "0".repeat(64),
            macos: false,
        }
    }

    fn digest(c: char) -> Digest {
        Digest::try_from(format!("sha256:{}", hex(c))).expect("digest")
    }

    /// The release of `want` as the publication has it, with `more` assets after its files.
    fn expected(more: &[&str]) -> Expected {
        let mut assets: Vec<_> = want()
            .subjects
            .into_iter()
            .map(|subject| crate::publication::ExpectedAsset {
                digest: Digest::try_from(format!("sha256:{}", subject.sha256)).expect("digest"),
                name: subject.name,
            })
            .collect();
        for name in more {
            assets.push(crate::publication::ExpectedAsset {
                name: (*name).to_owned(),
                digest: digest('9'),
            });
        }
        Expected::new(assets, digest('e')).expect("expected")
    }

    #[test]
    fn the_wants_are_the_files_and_the_image_of_the_plan() {
        let plan = tag_plan();
        // A publication with a signature: the statement does not name it.
        let signed = expected(&["SHA256SUMS.sig"]);
        let [files, image] = wants(&plan, &signed, "bitcldr/tadoru").expect("wants");
        assert_eq!(files.subjects, want().subjects);
        assert_eq!(
            image.subjects,
            [Subject {
                name: "ghcr.io/bitcldr/tadoru".to_owned(),
                sha256: hex('e'),
            }]
        );
        for found in [&files, &image] {
            assert_eq!(found.commit, SHA);
            assert_eq!(found.git_ref, "refs/tags/v0.2.0");
            assert_eq!(found.repository, "https://github.com/bitcldr/tadoru");
        }
        // A release without one of the files has no statement to check.
        let mut short = want().subjects;
        short.pop();
        let assets = short
            .into_iter()
            .map(|subject| crate::publication::ExpectedAsset {
                digest: Digest::try_from(format!("sha256:{}", subject.sha256)).expect("digest"),
                name: subject.name,
            })
            .collect();
        let three = Expected::new(assets, digest('e')).expect("expected");
        assert!(matches!(
            wants(&plan, &three, "bitcldr/tadoru"),
            Err(Error::ExpectedAssets { .. })
        ));
    }

    /// The plan decides whether the statement names the macOS archive: with it, a statement of the
    /// other files alone is refused, and so is one that names it where the plan has none.
    #[test]
    fn the_statement_names_the_macos_archive_exactly_where_the_plan_does() {
        let archive = subject("tadoru-0.2.0-macos-arm64.tar.gz", '9');
        let mut five = want().subjects;
        five.insert(2, archive.clone());
        let with = Plan {
            macos: true,
            ..tag_plan()
        };
        let release = expected(&[archive.name.as_str()]);
        let [files, _] = wants(&with, &release, "bitcldr/tadoru").expect("wants");
        assert_eq!(files.subjects, five);
        assert!(check(&bundle(&statement(&five)), &files).is_ok());
        let without = check(&bundle(&statement(&want().subjects)), &files);
        assert!(without.is_err_and(|detail| detail.contains("its subjects are")));
        refused(&bundle(&statement(&five)), "its subjects are");
        // A plan with the archive and a release that lacks it have no statement to check.
        assert!(matches!(
            wants(&with, &expected(&[]), "bitcldr/tadoru"),
            Err(Error::ExpectedAssets { .. })
        ));
    }

    /// A payload whose `SHA256SUMS` lists the files of `want`, and the SHA-256 of that list.
    fn payload() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().expect("dir");
        let sums: String = want()
            .subjects
            .iter()
            .filter(|subject| subject.name != "SHA256SUMS")
            .map(|subject| format!("{}  {}\n", subject.sha256, subject.name))
            .collect();
        std::fs::write(dir.path().join("SHA256SUMS"), &sums).expect("sums");
        let digest = format!(
            "{:x}",
            <sha2::Sha256 as sha2::Digest>::digest(sums.as_bytes())
        );
        (dir, digest)
    }

    /// The subjects of the files of `payload`: the digest of SHA256SUMS is its own.
    fn file_subjects(sums: &str) -> Vec<Subject> {
        let mut subjects = want().subjects;
        for subject in &mut subjects {
            if subject.name == "SHA256SUMS" {
                subject.sha256 = sums.to_owned();
            }
        }
        subjects
    }

    /// Writes the two bundles, of the files and of the image `image`, and gives their paths.
    fn bundles(dir: &Path, sums: &str, image: char) -> (std::path::PathBuf, std::path::PathBuf) {
        let files = dir.join("files.json");
        std::fs::write(&files, bundle(&statement(&file_subjects(sums)))).expect("files");
        let image_path = dir.join("image.json");
        let subject = Subject {
            name: "ghcr.io/bitcldr/tadoru".to_owned(),
            sha256: hex(image),
        };
        std::fs::write(&image_path, bundle(&statement(&[subject]))).expect("image");
        (files, image_path)
    }

    fn release(
        plan: &Plan,
        dir: &Path,
        sums: &str,
        files: &Path,
        image: &Path,
    ) -> Result<(), Error> {
        let image_digest = format!("sha256:{}", hex('e'));
        let bundles = Bundles { files, image };
        check_release(plan, dir, sums, &image_digest, "bitcldr/tadoru", &bundles).map(drop)
    }

    #[test]
    fn the_release_passes_with_both_of_its_bundles() {
        let (dir, sums) = payload();
        let (files, image) = bundles(dir.path(), &sums, 'e');
        let image_digest = format!("sha256:{}", hex('e'));
        let bundles = Bundles {
            files: &files,
            image: &image,
        };
        let plan = tag_plan();
        let [(files_want, files_found), (image_want, image_found)] = check_release(
            &plan,
            dir.path(),
            &sums,
            &image_digest,
            "bitcldr/tadoru",
            &bundles,
        )
        .expect("both statements");
        let mut sorted = file_subjects(&sums);
        sorted.sort();
        assert_eq!(files_found, sorted);
        assert_eq!(image_found.len(), 1);
        assert_eq!(files_want.commit, SHA);
        assert_eq!(image_want.subjects, image_found);
    }

    #[test]
    fn swapped_bundles_or_an_image_of_other_bytes_are_refused() {
        let (dir, sums) = payload();
        let plan = tag_plan();
        let (files, image) = bundles(dir.path(), &sums, 'e');
        assert!(release(&plan, dir.path(), &sums, &files, &image).is_ok());
        assert!(matches!(
            release(&plan, dir.path(), &sums, &image, &files),
            Err(Error::Statement { .. })
        ));
        // The two bundles of the files: the image is never checked against its own statement.
        assert!(matches!(
            release(&plan, dir.path(), &sums, &files, &files),
            Err(Error::Statement { .. })
        ));
        let (files, other) = bundles(dir.path(), &sums, 'f');
        assert!(matches!(
            release(&plan, dir.path(), &sums, &files, &other),
            Err(Error::Statement { path, .. }) if path == other
        ));
    }

    #[test]
    fn a_test_run_a_linked_bundle_or_other_sums_are_refused() {
        let (dir, sums) = payload();
        let (files, image) = bundles(dir.path(), &sums, 'e');
        let test_plan = Plan {
            kind: Kind::Test,
            ..tag_plan()
        };
        assert!(matches!(
            release(&test_plan, dir.path(), &sums, &files, &image),
            Err(Error::PublishTest { .. })
        ));
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&image, &link).expect("link");
        assert!(matches!(
            release(&tag_plan(), dir.path(), &sums, &files, &link),
            Err(Error::StatementNotFile { .. })
        ));
        assert!(matches!(
            release(&tag_plan(), dir.path(), &"5".repeat(64), &files, &image),
            Err(Error::PayloadSumsDigest { .. })
        ));
    }

    /// A real bundle that the pinned version of `actions/attest-build-provenance` made in a scratch
    /// repository, and what it names. `want.json` holds `action` (the `uses:` value of the pin in
    /// release.yml), `subjects` (name and sha256), `commit`, `git_ref` and `repository`. The bundle
    /// comes from a run of a workflow `.github/workflows/release.yml`, as this check requires. A new
    /// pin of the action needs a new pair of files.
    #[test]
    fn a_real_bundle_of_the_pinned_action_passes() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/provenance");
        let (Ok(bundle_bytes), Ok(want_text)) = (
            std::fs::read(dir.join("bundle.json")),
            std::fs::read_to_string(dir.join("want.json")),
        ) else {
            panic!(
                "{} holds no bundle.json and want.json of the pinned attestation action yet",
                dir.display()
            );
        };
        let fixture: Value = serde_json::from_str(&want_text).expect("want.json");
        let field = |name: &str| fixture[name].as_str().expect(name).to_owned();
        let workflow = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/release.yml"),
        )
        .expect("release.yml");
        let action = field("action");
        // Each step of the action pins the version of the fixture, the files and the image alike.
        let pins: Vec<&str> = workflow
            .lines()
            .filter_map(|line| {
                line.trim()
                    .strip_prefix("uses: actions/attest-build-provenance@")
            })
            .collect();
        assert_eq!(pins.len(), 2, "release.yml has two steps of the action");
        for pin in pins {
            assert!(
                format!("actions/attest-build-provenance@{pin}")
                    .starts_with(&format!("{action} #")),
                "the fixture is of {action}, and a step pins {pin}"
            );
        }
        let subjects: Vec<Subject> = fixture["subjects"]
            .as_array()
            .expect("subjects")
            .iter()
            .map(|subject| Subject {
                name: subject["name"].as_str().expect("name").to_owned(),
                sha256: subject["sha256"].as_str().expect("sha256").to_owned(),
            })
            .collect();
        let commit = field("commit");
        let mut real = Want {
            subjects,
            commit: &commit,
            git_ref: field("git_ref"),
            repository: field("repository"),
        };
        check(&bundle_bytes, &real).expect("the real bundle");
        real.subjects[0].sha256 = hex('0');
        assert!(
            check(&bundle_bytes, &real).is_err(),
            "a changed digest passes"
        );
    }

    #[test]
    fn a_bundle_file_that_is_a_link_or_missing_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("bundle.json");
        std::fs::write(&file, bundle(&statement(&want().subjects))).expect("write");
        assert!(check_file(&file, &want()).is_ok());
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&file, &link).expect("link");
        assert!(matches!(
            check_file(&link, &want()),
            Err(Error::StatementNotFile { .. })
        ));
        assert!(matches!(
            check_file(&dir.path().join("none.json"), &want()),
            Err(Error::StatementFile { .. })
        ));
        assert!(matches!(
            check_file(dir.path(), &want()),
            Err(Error::StatementNotFile { .. })
        ));
    }
}
