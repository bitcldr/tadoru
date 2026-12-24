//! `release check-statements` as the job `publish` runs it: the built helper, a plan of a tag run
//! with the digest of this helper, a payload with its copy of the plan and its `SHA256SUMS`, and
//! the two bundles that the attestation steps write. The flags bind each bundle to its statement,
//! so the right pair passes, and a missing, swapped or wrong image bundle fails.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const HELPER: &str = env!("CARGO_BIN_EXE_xtask");
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const IMAGE: &str = "ghcr.io/bitcldr/tadoru";

fn hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

struct Release {
    dir: tempfile::TempDir,
    sums: String,
    image_digest: String,
}

impl Release {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
}

/// The plan, the payload and the bundles of the files and of the image.
fn release() -> Release {
    let dir = tempfile::tempdir().expect("dir");
    let helper = std::fs::read(HELPER).expect("the helper");
    let plan = format!(
        "{{\n  \"sha\": \"{SHA}\",\n  \"kind\": \"tag\",\n  \"tag\": \"v0.2.0\",\n  \"version\": \"0.2.0\",\n  \"cargo_version\": \"0.2.0\",\n  \"image\": \"{IMAGE}\",\n  \"notes_from\": null,\n  \"run_id\": 9000,\n  \"run_number\": 42,\n  \"helper_sha256\": \"{}\",\n  \"macos\": true\n}}\n",
        hex(&helper)
    );
    std::fs::write(dir.path().join("plan.json"), &plan).expect("plan");
    let payload = dir.path().join("payload");
    std::fs::create_dir(&payload).expect("payload");
    std::fs::write(payload.join("plan.json"), &plan).expect("the copy");
    let files = [
        ("tadoru-0.2.0-linux-amd64.tar.gz", "a".repeat(64)),
        ("tadoru-0.2.0-linux-arm64.tar.gz", "b".repeat(64)),
        ("tadoru-0.2.0-macos-arm64.tar.gz", "c".repeat(64)),
        ("tadoru-install.sh", "d".repeat(64)),
        ("tadoru-image-digest.txt", "7".repeat(64)),
    ];
    let sums: String = files
        .iter()
        .map(|(name, digest)| format!("{digest}  {name}\n"))
        .collect();
    std::fs::write(payload.join("SHA256SUMS"), &sums).expect("sums");
    let sums = hex(sums.as_bytes());
    let mut subjects: Vec<(String, String)> = files
        .iter()
        .map(|(name, digest)| ((*name).to_owned(), digest.clone()))
        .collect();
    subjects.push(("SHA256SUMS".to_owned(), sums.clone()));
    std::fs::write(dir.path().join("files.json"), bundle(&subjects)).expect("files");
    let image = "e".repeat(64);
    std::fs::write(
        dir.path().join("image.json"),
        bundle(&[(IMAGE.to_owned(), image.clone())]),
    )
    .expect("image");
    std::fs::write(
        dir.path().join("other-image.json"),
        bundle(&[(IMAGE.to_owned(), "f".repeat(64))]),
    )
    .expect("other image");
    Release {
        dir,
        sums,
        image_digest: format!("sha256:{image}"),
    }
}

/// A bundle of the form that GitHub writes, whose statement names `subjects`.
fn bundle(subjects: &[(String, String)]) -> Vec<u8> {
    let subjects: Vec<Value> = subjects
        .iter()
        .map(|(name, sha256)| json!({ "name": name, "digest": { "sha256": sha256 } }))
        .collect();
    let statement = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": { "buildDefinition": {
            "externalParameters": { "workflow": {
                "ref": "refs/tags/v0.2.0",
                "repository": "https://github.com/bitcldr/tadoru",
                "path": ".github/workflows/release.yml",
            } },
            "resolvedDependencies": [{
                "uri": "git+https://github.com/bitcldr/tadoru@refs/tags/v0.2.0",
                "digest": { "gitCommit": SHA },
            }],
        } },
    });
    let payload =
        base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&statement).unwrap());
    serde_json::to_vec(&json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": { "certificate": { "rawBytes": "MIIB" } },
        "dsseEnvelope": { "payload": payload, "payloadType": "application/vnd.in-toto+json",
            "signatures": [{ "sig": "MEUCIQ" }] },
    }))
    .unwrap()
}

/// Runs the command with the variables of the tag run, and gives whether it passed and its text.
fn check(release: &Release, files: &Path, image: &Path) -> (bool, String) {
    let done = Command::new(HELPER)
        .args(["release", "check-statements", "--plan"])
        .arg(release.path("plan.json"))
        .arg("--payload")
        .arg(release.path("payload"))
        .args([
            "--sums",
            &release.sums,
            "--image-digest",
            &release.image_digest,
        ])
        .arg("--files")
        .arg(files)
        .arg("--image")
        .arg(image)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GITHUB_RUN_ID", "9000")
        .env("GITHUB_RUN_NUMBER", "42")
        .env("GITHUB_EVENT_NAME", "push")
        .env("GITHUB_REF", "refs/tags/v0.2.0")
        .env("GITHUB_REPOSITORY", "bitcldr/tadoru")
        .output()
        .expect("the helper starts");
    let text = String::from_utf8_lossy(&[done.stdout, done.stderr].concat()).into_owned();
    (done.status.success(), text)
}

#[test]
fn the_right_bundles_pass_and_print_what_they_name() {
    let release = release();
    let (passed, text) = check(
        &release,
        &release.path("files.json"),
        &release.path("image.json"),
    );
    assert!(passed, "{text}");
    assert!(
        text.contains(&format!(
            "statement=files commit={SHA} ref=refs/tags/v0.2.0"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "statement=image commit={SHA} ref=refs/tags/v0.2.0"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!("subject={IMAGE} sha256:{}", "e".repeat(64))),
        "{text}"
    );
    assert!(
        text.contains("subject=tadoru-0.2.0-macos-arm64.tar.gz sha256:cc"),
        "{text}"
    );
}

#[test]
fn a_missing_swapped_or_wrong_image_bundle_fails() {
    let release = release();
    let files = release.path("files.json");
    let image = release.path("image.json");
    for (case, files, image) in [
        ("swapped", image.clone(), files.clone()),
        ("the files twice", files.clone(), files.clone()),
        ("the image twice", image.clone(), image.clone()),
        ("a missing image", files.clone(), release.path("none.json")),
        (
            "an image of other bytes",
            files.clone(),
            release.path("other-image.json"),
        ),
    ] {
        let (passed, text) = check(&release, &files, &image);
        assert!(!passed, "{case}: {text}");
        assert!(text.contains("attestation bundle"), "{case}: {text}");
    }
}

/// The final stage of `release publish` names each bundle that it lacks, before it reads anything.
#[test]
fn the_final_stage_needs_both_bundles_on_its_command_line() {
    for (given, lacks) in [("--files", "--image"), ("--image", "--files")] {
        let done = Command::new(HELPER)
            .args(["release", "publish", "--stage", "final", "--plan", "none"])
            .args(["--payload", "none", "--sums", "none"])
            .args(["--image-digest", "none", given, "none"])
            .env_clear()
            .output()
            .expect("the helper starts");
        assert_eq!(done.status.code(), Some(2), "{given}");
        let text = String::from_utf8_lossy(&done.stderr).into_owned();
        assert!(text.contains(&format!("{lacks} <")), "{given}: {text}");
    }
}
