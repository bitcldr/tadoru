//! `cargo xtask`: the builds and checks of a developer, and the release tasks of the repository.
//! The release workflow runs the release tasks, and a developer can run them by hand with the
//! variables of a run set.

mod archive;
mod binary;
mod build;
mod checkout;
mod dev;
mod error;
mod event;
mod gate;
mod github;
mod image;
mod layer;
mod payload;
mod plan;
mod publication;
mod publish;
mod registry;
mod run;
#[cfg(test)]
mod runnable;
mod signature;
mod statement;
mod tools;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use crate::error::Error;

use crate::event::{Env, Source, Trigger};
use crate::plan::{Kind, Plan};

#[derive(Parser)]
#[command(
    name = "xtask",
    bin_name = "cargo xtask",
    about = "The builds, the checks and the release tasks of the repository"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// The flags of the commands of a developer.
#[derive(Args)]
struct Local {
    /// Print each step and run none.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Build the web console into console/out/: install its packages as its lock file says, then
    /// build.
    BuildConsole(Local),
    /// Build the server with no console in it: `cargo build --release`.
    BuildServer(Local),
    /// Build the console, then the server that embeds it.
    BuildAll(Local),
    /// The checks of the console: types, lint, format, tests and the build.
    CheckConsole(Local),
    /// The checks of the server: tests, clippy with warnings as errors, and the format.
    CheckServer(Local),
    /// Every check of the repository: the server, then the console.
    CheckAll(Local),
    /// Build a release payload from plan.json into a directory, at the top of a clean checkout of
    /// its commit: install zig and cargo-zigbuild as mise.lock says, then `release build`. It
    /// needs GNU binutils readelf on PATH, which reads each binary before the archives are
    /// written.
    ReleaseBuild {
        /// The plan.json of the plan job.
        plan: PathBuf,
        /// Where the payload goes: a new or empty directory outside the checkout.
        out: PathBuf,
        #[command(flatten)]
        local: Local,
    },
    /// The steps of a release.
    #[command(subcommand)]
    Release(Release),
}

#[derive(Subcommand)]
enum Release {
    /// Read the event of the run and decide which commit and version it releases, and write
    /// plan.json with the SHA-256 of this helper binary. It reads GITHUB_EVENT_NAME,
    /// GITHUB_EVENT_PATH, GITHUB_REF, GITHUB_SHA, GITHUB_REPOSITORY, GITHUB_RUN_ID and
    /// GITHUB_RUN_NUMBER, for every trigger, and refuses a run that may not release. A tag run
    /// releases its tag, whose version is the Cargo version. A run by hand on main is a test build
    /// of the Cargo version, which never publishes. Run it in a full checkout of the source
    /// commit: git fetches main, and the tag of a tag run, from origin, and `gh` reads the CI
    /// runs, releases and tags of the repository with GH_TOKEN. It prints `helper=<path>`, the
    /// binary whose digest the plan holds.
    Plan {
        /// Where plan.json goes, outside the checkout.
        #[arg(long)]
        out: PathBuf,
    },
    /// Refuse a plan.json that is not of this run: GITHUB_RUN_ID, GITHUB_RUN_NUMBER,
    /// GITHUB_EVENT_NAME, GITHUB_REF and GITHUB_REPOSITORY, or whose version does not follow from
    /// its Cargo version. The build job names its checkout, which must be the clean top level of
    /// a work tree at the planned commit and Cargo version. The publish job names the payload,
    /// whose plan.json must be the plan byte for byte, and the helper that runs must be the one
    /// that wrote the plan.
    #[command(group(clap::ArgGroup::new("against").required(true).args(["checkout", "payload"])))]
    CheckPlan {
        /// The plan.json of the plan job.
        #[arg(long)]
        plan: PathBuf,
        /// The checkout of the build job.
        #[arg(long)]
        checkout: Option<PathBuf>,
        /// The downloaded payload of the publish job.
        #[arg(long)]
        payload: Option<PathBuf>,
    },
    /// Build the console of a release into console/out of the checkout of the planned commit, which
    /// is the working directory, after the checks of check-plan --checkout. Every binary of the
    /// release then embeds these files: `release build` with --console, and the build on macOS.
    Console {
        /// The plan.json of the plan job.
        #[arg(long)]
        plan: PathBuf,
    },
    /// Build the payload of a release in the checkout of the planned commit, which is the working
    /// directory: the checks of check-plan --checkout first, then the console once, both Linux
    /// binaries with `cargo zigbuild`, `readelf` of each (the machine, and no GLIBC_ version above
    /// 2.31) and the --version line where this host runs the amd64 binary, and into --out the
    /// archive of each target, tadoru-install.sh of the commit, and plan.json byte for byte.
    /// release sums completes the payload once the image is there. The macOS binary comes from
    /// --macos-binary, where the plan names a macOS archive. It takes zig and cargo-zigbuild from
    /// `mise which` with the lock of mise.lock required and refuses any tool of another version
    /// than its pin. The builds start with an empty environment and an allowlist of variables.
    Build {
        /// The plan.json of the plan job.
        #[arg(long)]
        plan: PathBuf,
        /// Where the payload goes: a new or empty directory outside the checkout.
        #[arg(long)]
        out: PathBuf,
        /// The console that release console built. Without it, this command builds the console.
        #[arg(long)]
        console: Option<PathBuf>,
        /// The binary of the macOS archive, built on macOS from the planned commit. It is needed
        /// where the plan names a macOS archive, and refused where it does not.
        #[arg(long)]
        macos_binary: Option<PathBuf>,
    },
    /// Write the last two files of a payload, after check-plan of this run, once release build wrote
    /// it and the image is in it as tadoru-<version>-image.tar. tadoru-image-digest.txt holds the
    /// one line `<image>@sha256:<hex>`, the name of the image and the digest of its index. SHA256SUMS
    /// lists the archives that the plan names, tadoru-install.sh and that file. It replaces no
    /// file, and check-payload then checks both. It prints `image_digest=<digest>`.
    Sums {
        /// The plan.json of the plan job.
        #[arg(long)]
        plan: PathBuf,
        /// The payload directory.
        #[arg(long)]
        payload: PathBuf,
    },
    /// Check the payload that release build and release sums wrote, after check-plan of this run:
    /// exactly the archives that the plan names, tadoru-install.sh, tadoru-image-digest.txt,
    /// SHA256SUMS of those, plan.json byte for byte, and the image, which tadoru-image-digest.txt
    /// must name by its digest. Each archive holds exactly the files of a release, with their modes
    /// and owner 0, and is the archive that release build writes of them. The image,
    /// tadoru-<version>-image.tar, is the OCI archive that BuildKit exports: one image index of
    /// linux/amd64 and linux/arm64, each with the binary of its archive and
    /// cap_net_bind_service=+ep. It prints `image_digest=<digest>`, the digest of that index, which
    /// GHCR must report. Without --checkout or --sums the check of the archives and the script is
    /// of the shape alone: a payload made again with other files and new sums passes it. Without
    /// --image-digest the image is checked for its form and its binaries alone: an image made again
    /// of the same binaries on another base passes it.
    CheckPayload {
        /// The plan.json of the plan job.
        #[arg(long)]
        plan: PathBuf,
        /// The payload directory.
        #[arg(long)]
        payload: PathBuf,
        /// The checkout of the planned commit: each file of the archives but the binary, and
        /// tadoru-install.sh, must be that file of the commit.
        #[arg(long)]
        checkout: Option<PathBuf>,
        /// The SHA-256 of SHA256SUMS that the build job gave as a job output.
        #[arg(long)]
        sums: Option<String>,
        /// The digest of the image, `sha256:<hex>`, that the build job gave as a job output.
        #[arg(long)]
        image_digest: Option<String>,
    },
    /// Publish the release of the plan, one stage at a time. Only the plan of a tag run publishes.
    /// It copies the payload into a new private directory under RUNNER_TEMP, and runs check-plan
    /// and the full check-payload, with --sums and --image-digest, on that copy before any read of
    /// GitHub. It also holds --signature to SHA256SUMS of that copy and to the release key that
    /// this helper carries, and refuses where it carries none. The signature is the last asset of
    /// the release, SHA256SUMS.sig. Then it reads GitHub and the registry, decides, and writes one
    /// step at a time: the draft stage makes the draft and its assets, and the final stage pushes
    /// the image, publishes and checks the release. The attestation steps of the workflow run
    /// between the two stages: they make the statements and upload them to GitHub. The final stage
    /// takes their two bundles, and holds the fields of each to the bytes that it publishes before
    /// any request. It checks no signature of a bundle, and does not ask whether GitHub keeps it. A
    /// draft is not on the public list of releases, but who can write to the repository sees it. It
    /// reads GITHUB_REPOSITORY, GITHUB_EVENT_NAME, GITHUB_RUN_ID, GITHUB_RUN_NUMBER and GITHUB_REF.
    /// gh reads GH_TOKEN, and skopeo the login in its auth file. The final stage prints
    /// `verified=<tag>` after the check.
    Publish {
        #[arg(long, value_enum)]
        stage: publish::flow::Stage,
        /// The plan.json of the plan job.
        #[arg(long)]
        plan: PathBuf,
        /// The downloaded payload.
        #[arg(long)]
        payload: PathBuf,
        /// The SHA-256 of SHA256SUMS that the build job gave as a job output.
        #[arg(long)]
        sums: String,
        /// The digest of the image, `sha256:<hex>`, that the build job gave as a job output.
        #[arg(long)]
        image_digest: String,
        /// The signature of SHA256SUMS, as the job sign made it.
        #[arg(long)]
        signature: PathBuf,
        /// The bundle of the statement of the files. The final stage needs it, and the draft
        /// stage does not read it.
        #[arg(long, required_if_eq("stage", "final"))]
        files: Option<PathBuf>,
        /// The bundle of the statement of the image, as --files.
        #[arg(long, required_if_eq("stage", "final"))]
        image: Option<PathBuf>,
    },
    /// Make every check of publish that asks nothing of GitHub or the registry: the plan of a tag
    /// run, the full check-payload of a private copy with --sums and --image-digest, and the
    /// signature of SHA256SUMS by the release key that this helper carries. The publish job runs it
    /// before it downloads or logs in to anything. It prints `signed=<tag>`.
    CheckSignature {
        /// The plan.json of the plan job.
        #[arg(long)]
        plan: PathBuf,
        /// The downloaded payload.
        #[arg(long)]
        payload: PathBuf,
        /// The SHA-256 of SHA256SUMS that the build job gave as a job output.
        #[arg(long)]
        sums: String,
        /// The digest of the image, `sha256:<hex>`, that the build job gave as a job output.
        #[arg(long)]
        image_digest: String,
        /// The signature of SHA256SUMS, as the job sign made it.
        #[arg(long)]
        signature: PathBuf,
    },
    /// Check the two provenance statements of a release before the final stage of publish. Each
    /// bundle, as the attestation step wrote it, must hold one in-toto statement of SLSA provenance
    /// v1 whose subjects are exactly the expected names and SHA-256 digests, and that names the
    /// planned commit, the tag of the run and .github/workflows/release.yml of GITHUB_REPOSITORY.
    /// The files are the archives of the plan, tadoru-install.sh, tadoru-image-digest.txt and
    /// SHA256SUMS, with the sums that SHA256SUMS of the payload gives, held to --sums. The image is
    /// the image of the plan by --image-digest. It reads the same variables as check-plan, checks
    /// no signature and makes no request. It prints each statement with its commit and its
    /// subjects.
    CheckStatements {
        /// The plan.json of the plan job.
        #[arg(long)]
        plan: PathBuf,
        /// The downloaded payload.
        #[arg(long)]
        payload: PathBuf,
        /// The SHA-256 of SHA256SUMS that the build job gave as a job output.
        #[arg(long)]
        sums: String,
        /// The digest of the image, `sha256:<hex>`, that the build job gave as a job output.
        #[arg(long)]
        image_digest: String,
        /// The bundle of the statement of the files.
        #[arg(long)]
        files: PathBuf,
        /// The bundle of the statement of the image.
        #[arg(long)]
        image: PathBuf,
    },
    /// Refuse a helper whose release key, the text of packaging/release-key.pem, is not an Ed25519
    /// public key. The release runs it before the job that has the private key. It prints
    /// `release_key=<fingerprint>`, the SHA-256 of the DER of the public key.
    CheckKey,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let done = match cli.command {
        Command::BuildConsole(local) => {
            return developer(Ok(dev::Task::BuildConsole.steps()), &local);
        }
        Command::BuildServer(local) => {
            return developer(Ok(dev::Task::BuildServer.steps()), &local);
        }
        Command::BuildAll(local) => return developer(Ok(dev::Task::BuildAll.steps()), &local),
        Command::CheckConsole(local) => {
            return developer(Ok(dev::Task::CheckConsole.steps()), &local);
        }
        Command::CheckServer(local) => {
            return developer(Ok(dev::Task::CheckServer.steps()), &local);
        }
        Command::CheckAll(local) => return developer(Ok(dev::Task::CheckAll.steps()), &local),
        Command::ReleaseBuild { plan, out, local } => {
            return developer(dev::release_build(&plan, &out), &local);
        }
        Command::Release(Release::Plan { out }) => plan(&out),
        Command::Release(Release::CheckPlan {
            plan,
            checkout,
            payload,
        }) => check_plan(&plan, checkout.as_deref(), payload.as_deref()).map(drop),
        Command::Release(Release::Console { plan }) => release_console(&plan),
        Command::Release(Release::Build {
            plan,
            out,
            console,
            macos_binary,
        }) => {
            let built = build::Built {
                console: console.as_deref(),
                macos: macos_binary.as_deref(),
            };
            release_build(&plan, &out, &built)
        }
        Command::Release(Release::Sums { plan, payload }) => release_sums(&plan, &payload),
        Command::Release(Release::CheckPayload {
            plan,
            payload,
            checkout,
            sums,
            image_digest,
        }) => check_payload(
            &plan,
            &payload,
            checkout.as_deref(),
            sums.as_deref(),
            image_digest.as_deref(),
        ),
        Command::Release(Release::Publish {
            stage,
            plan,
            payload,
            sums,
            image_digest,
            signature,
            files,
            image,
        }) => {
            let bundles = files
                .as_deref()
                .zip(image.as_deref())
                .map(|(files, image)| statement::Bundles { files, image });
            let built = Handed {
                sums: &sums,
                image_digest: &image_digest,
                signature: &signature,
            };
            release_publish(stage, &plan, &payload, &built, bundles)
        }
        Command::Release(Release::CheckSignature {
            plan,
            payload,
            sums,
            image_digest,
            signature,
        }) => {
            let built = Handed {
                sums: &sums,
                image_digest: &image_digest,
                signature: &signature,
            };
            check_signature(&plan, &payload, &built)
        }
        Command::Release(Release::CheckStatements {
            plan,
            payload,
            sums,
            image_digest,
            files,
            image,
        }) => check_statements(&plan, &payload, &sums, &image_digest, &files, &image),
        Command::Release(Release::CheckKey) => {
            signature::check_key().map(|fingerprint| println!("release_key={fingerprint}"))
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the steps of a command of a developer. A step that fails gives its own exit code.
fn developer(steps: Result<Vec<dev::Step>, Error>, local: &Local) -> ExitCode {
    match steps.and_then(|steps| dev::execute(&dev::top(), &steps, local.dry_run, None)) {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(failed)) => {
            let code = failed.code;
            eprintln!("error: {}", failed.into_error());
            ExitCode::from(code)
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn plan(out: &Path) -> Result<(), Error> {
    let env = Env {
        event_name: variable("GITHUB_EVENT_NAME")?,
        git_ref: variable("GITHUB_REF")?,
        sha: variable("GITHUB_SHA")?,
        repository: variable("GITHUB_REPOSITORY")?,
    };
    let path = std::path::PathBuf::from(variable("GITHUB_EVENT_PATH")?);
    let json =
        std::fs::read_to_string(&path).map_err(|source| Error::EventFile { path, source })?;
    let run_id = number("GITHUB_RUN_ID")?;
    let run_number = number("GITHUB_RUN_NUMBER")?;
    let source = event::source(&env, &json)?;
    let dir = Path::new(".");
    checkout::confirm(dir, &source)?;
    let repository = &env.repository;
    check_ci(&source, repository)?;
    let declared = checkout::declared_version(dir)?;
    let releases: Vec<gate::GhRelease> =
        run::gh_api(&format!("repos/{repository}/releases?per_page=100"), ".[]")?;
    gate::only_release_tags(&releases)?;
    let version = match &source.trigger {
        Trigger::Tag(tag) => gate::tag_version(tag, &declared)?,
        Trigger::Test => gate::release_version(&declared)?,
    };
    let tags: Vec<gate::Tag> =
        run::gh_api(&format!("repos/{repository}/tags?per_page=100"), ".[]")?;
    gate::order(&version, &tags)?;
    let (helper, helper_sha256) = plan::helper()?;
    let notes_from = gate::notes_base(&version, &releases).map(str::to_owned);
    let event = match source.trigger {
        Trigger::Tag(_) => "push",
        Trigger::Test => "workflow_dispatch",
    };
    let macos = plan::macos(
        event::public(event, &json)?,
        std::env::var("MACOS_RELEASES").ok().as_deref(),
    );
    let planned = Plan {
        sha: source.sha.clone(),
        kind: match source.trigger {
            Trigger::Test => Kind::Test,
            Trigger::Tag(_) => Kind::Tag,
        },
        tag: format!("v{version}"),
        version: version.to_string(),
        cargo_version: declared,
        image: source.image.clone(),
        notes_from: notes_from.clone(),
        run_id,
        run_number,
        helper_sha256,
        macos,
    };
    planned.write(out, &checkout::top_level(dir)?)?;
    println!("sha={}", source.sha.as_str());
    println!("kind={}", source.trigger.kind());
    if let Trigger::Tag(tag) = &source.trigger {
        println!("tag={tag}");
    }
    println!("image={}", source.image);
    println!("version={version}");
    println!("notes_from={}", notes_from.unwrap_or_default());
    println!("macos={macos}");
    println!("helper={}", helper.display());
    Ok(())
}

/// The plan is of this run, and of the checkout of the build job or of the payload and the helper
/// of the publish job.
fn check_plan(
    path: &Path,
    checkout: Option<&Path>,
    payload: Option<&Path>,
) -> Result<(Plan, Vec<u8>), Error> {
    let (planned, bytes) = Plan::read(path)?;
    planned.check_run(number("GITHUB_RUN_ID")?, number("GITHUB_RUN_NUMBER")?)?;
    planned.check_version()?;
    planned.check_event(&variable("GITHUB_EVENT_NAME")?, &variable("GITHUB_REF")?)?;
    planned.check_image(&event::image(&variable("GITHUB_REPOSITORY")?)?)?;
    if let Some(dir) = checkout {
        // The commit first, before anything reads a file of the tree.
        at_planned_commit(&planned, dir)?;
        checkout::clean(dir)?;
        planned.check_cargo(&checkout::declared_version(dir)?)?;
    }
    if let Some(dir) = payload {
        plan::check_copy(&bytes, path, &dir.join(plan::PAYLOAD_COPY))?;
        planned.check_helper(&plan::helper()?.1)?;
    }
    Ok((planned, bytes))
}

/// The console alone, in the checkout that check-plan proved first.
fn release_console(path: &Path) -> Result<(), Error> {
    let dir = Path::new(".");
    let top = build::at_top(dir)?;
    check_plan(path, Some(dir), None)?;
    build::console(dir, &tools::Mise::new(&top)?)
}

/// Steps 1 to 4 of the build, in the checkout that check-plan proved first. Every tool is
/// resolved and checked before the first step runs, and so is what earlier jobs built.
fn release_build(path: &Path, out: &Path, built: &build::Built<'_>) -> Result<(), Error> {
    let dir = Path::new(".");
    let top = build::at_top(dir)?;
    let (planned, bytes) = check_plan(path, Some(dir), None)?;
    built.check(planned.macos)?;
    build::prepare_out(out, &top)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let time = build::commit_time(dir, now)?;
    let release = tools::Release {
        time,
        sha: planned.sha.as_str(),
    };
    let mise = tools::Mise::new(&top)?;
    let mut server = tools::Server::prepare(dir, &top, &release, &mise)?;
    match built.console {
        Some(console) => server.console(console)?,
        None => build::console(dir, &mise)?,
    }
    build::binaries(dir, &server)?;
    // Before any archive holds the binaries.
    binary::check(dir, &planned.version, planned.sha.as_str())?;
    build::payload(dir, &planned.version, time, &bytes, built.macos, out)?;
    println!("payload={}", out.display());
    Ok(())
}

/// The file of the image digest and `SHA256SUMS`, after the checks of check-plan that need no
/// checkout.
fn release_sums(path: &Path, dir: &Path) -> Result<(), Error> {
    let (planned, _) = check_plan(path, None, None)?;
    let digest = payload::write_sums(dir, &planned.version, planned.macos, &planned.image)?;
    println!("image_digest={digest}");
    Ok(())
}

/// After the checks of check-plan that need no checkout.
fn check_payload(
    path: &Path,
    dir: &Path,
    checkout: Option<&Path>,
    sums: Option<&str>,
    image_digest: Option<&str>,
) -> Result<(), Error> {
    let (planned, bytes) = check_plan(path, None, None)?;
    let checked = payload::check(dir, &planned.version, planned.macos, &bytes, path, sums)?;
    let image = &planned.image;
    let image_digest = payload::check_image(dir, &planned.version, &checked, image, image_digest)?;
    if let Some(checkout) = checkout {
        at_planned_commit(&planned, checkout)?;
        let sha = planned.sha.as_str();
        payload::check_sources(&checked, |file| tools::file_at(checkout, sha, file))?;
    }
    println!("payload={}", dir.display());
    println!("image_digest={image_digest}");
    Ok(())
}

/// What the jobs before `publish` hand it beside the payload: the two digests of the build job, and
/// the file of the signature.
struct Handed<'h> {
    sums: &'h str,
    image_digest: &'h str,
    signature: &'h Path,
}

/// A payload that passed every check that asks nothing of any service.
struct Ready {
    planned: Plan,
    expected: publication::Expected,
    /// The private copy of the payload, with its signature.
    copy: PathBuf,
}

/// The private copy of the payload in a new directory, whose name holds `name`, its full check, and the
/// check of its signature.
fn ready(name: &str, path: &Path, dir: &Path, handed: &Handed<'_>) -> Result<Ready, Error> {
    let copy = release_dir(name);
    payload::stage(dir, &copy)?;
    let (planned, bytes) = check_plan(path, None, Some(&copy))?;
    // A test build is never published, whatever the workflow lets through.
    if planned.kind != Kind::Tag {
        return Err(Error::PublishTest {
            version: planned.version.clone(),
        });
    }
    let version = &planned.version;
    let macos = planned.macos;
    let checked = payload::check(&copy, version, macos, &bytes, path, Some(handed.sums))?;
    let image = &planned.image;
    let found = payload::check_image(&copy, version, &checked, image, Some(handed.image_digest))?;
    let image = publication::Digest::try_from(found)?;
    let expected = payload::expected(&copy, version, macos, handed.sums, image)?;
    let expected = signature::add_to_release(expected, handed.signature, &copy, handed.sums)?;
    Ok(Ready {
        planned,
        expected,
        copy,
    })
}

/// A directory of this process under the temporary directory of the runner. The last step of the
/// publish job removes each one.
fn release_dir(name: &str) -> PathBuf {
    let temp = std::env::var_os("RUNNER_TEMP").map_or_else(std::env::temp_dir, PathBuf::from);
    temp.join(format!("release-publish-{name}-{}", std::process::id()))
}

/// `release check-signature`: every check of `release publish` before its first request.
fn check_signature(path: &Path, dir: &Path, handed: &Handed<'_>) -> Result<(), Error> {
    let ready = ready("check", path, dir, handed)?;
    println!("signed={}", ready.planned.tag);
    Ok(())
}

/// `release publish`: the checks of `ready`, and only then the reads and writes of the stage.
fn release_publish(
    stage: publish::flow::Stage,
    path: &Path,
    payload_dir: &Path,
    handed: &Handed<'_>,
    bundles: Option<statement::Bundles<'_>>,
) -> Result<(), Error> {
    use publish::flow::{self, Done, Job};
    let repository = variable("GITHUB_REPOSITORY")?;
    let name = match stage {
        flow::Stage::Draft => "draft",
        flow::Stage::Final => "final",
    };
    let Ready {
        planned,
        expected,
        copy,
    } = ready(name, path, payload_dir, handed)?;
    let requests = release_dir(&format!("{name}-requests"));
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(&requests)
        .map_err(|source| Error::StagingDir {
            path: requests.clone(),
            source,
        })?;
    let programs = publish::Programs {
        gh: PathBuf::from("gh"),
        skopeo: PathBuf::from("skopeo"),
    };
    let mut run =
        |program, args: &[String], deadline, limits| programs.run(program, args, deadline, limits);
    let now = std::time::Instant::now;
    let wall = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    };
    let sleep = std::thread::sleep;
    let mut outside = publish::Outside {
        run: &mut run,
        now: &now,
        wall: &wall,
        sleep: &sleep,
    };
    let mut reader = publish::Reader::new(&mut outside, &planned, &repository, publish::BUDGET);
    let job = Job {
        plan: &planned,
        expected: &expected,
        repository: &repository,
        payload: &copy,
        requests: &requests,
        stage,
        bundles,
    };
    match flow::publish(&mut reader, &job)? {
        Done::Drafted { next } => println!("next={next}"),
        Done::Verified { tag } => println!("verified={tag}"),
    }
    Ok(())
}

/// `release check-statements`: the plan of this tag run, the subjects of the release from its
/// payload, and each bundle held to them.
fn check_statements(
    path: &Path,
    payload_dir: &Path,
    sums: &str,
    image_digest: &str,
    files: &Path,
    image: &Path,
) -> Result<(), Error> {
    let (planned, _) = check_plan(path, None, Some(payload_dir))?;
    let repository = variable("GITHUB_REPOSITORY")?;
    let bundles = statement::Bundles { files, image };
    let checked = statement::check_release(
        &planned,
        payload_dir,
        sums,
        image_digest,
        &repository,
        &bundles,
    )?;
    for (label, (want, found)) in ["files", "image"].into_iter().zip(checked) {
        println!(
            "statement={label} commit={} ref={}",
            want.commit, want.git_ref
        );
        for subject in found {
            println!("subject={} sha256:{}", subject.name, subject.sha256);
        }
    }
    Ok(())
}

/// The checkout `dir` is the top level of a work tree whose `HEAD` is the planned commit.
fn at_planned_commit(planned: &Plan, dir: &Path) -> Result<(), Error> {
    if !dir.is_dir() {
        return Err(Error::NoCheckout {
            path: dir.to_owned(),
        });
    }
    let top = checkout::top_level(dir)?;
    if std::fs::canonicalize(dir).ok().as_ref() != Some(&top) {
        return Err(Error::CheckoutNotTop {
            path: dir.to_owned(),
            top,
        });
    }
    planned.check_head(&checkout::head(dir)?)
}

/// A push run of ci.yml for the commit passed with its job `ci passed`. Where none passed, the
/// refusal is of the newest run, which comes first.
fn check_ci(source: &Source, repository: &str) -> Result<(), Error> {
    let sha = source.sha.as_str();
    let runs: Vec<gate::CiRun> = run::gh_api(
        &format!(
            "repos/{repository}/actions/workflows/ci.yml/runs?event=push&head_sha={sha}&per_page=100"
        ),
        ".workflow_runs[]",
    )?;
    let mut refused = None;
    for ci in &runs {
        let endpoint = format!(
            "repos/{repository}/actions/runs/{}/jobs?per_page=100",
            ci.id
        );
        let jobs: Vec<gate::Job> = run::gh_api(&endpoint, ".jobs[]")?;
        match gate::ci_passed(&source.sha, ci, &jobs) {
            Ok(()) => return Ok(()),
            Err(error) => {
                refused.get_or_insert(error);
            }
        }
    }
    Err(refused.unwrap_or(Error::NoCiRun {
        sha: sha.to_owned(),
    }))
}

fn number(name: &'static str) -> Result<u64, Error> {
    plan::number(name, &variable(name)?)
}

fn variable(name: &'static str) -> Result<String, Error> {
    std::env::var(name).map_err(|_| Error::MissingVariable { name })
}
