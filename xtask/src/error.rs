//! Why a task stopped. Each message says what was wrong and what to do about it.

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "the variable {name} is not set; run this task from the release workflow, or set it by hand"
    )]
    MissingVariable { name: &'static str },

    #[error("cannot read the event file {path}: {source}")]
    EventFile {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("the event file is not the JSON of a {event} event: {source}")]
    EventJson {
        event: &'static str,
        source: serde_json::Error,
    },

    #[error(
        "a release starts from a CI run on main, a tag v*, or a dispatch on main; this run came from the event {name}"
    )]
    UnknownEvent { name: String },

    #[error("{field} is {value:?}, and a commit is named by 40 lower-case hexadecimal digits")]
    BadSha { field: &'static str, value: String },

    #[error("the CI run came from the event {event:?}; only a push to main releases")]
    RunNotPush { event: String },

    #[error("the CI run is of the branch {branch:?}; only main releases")]
    RunNotMain { branch: String },

    #[error("the CI run ended with {conclusion:?}; only a run that passed releases")]
    RunNotPassed { conclusion: String },

    #[error("the run is of the workflow {path:?}; only .github/workflows/ci.yml starts a release")]
    RunOtherWorkflow { path: String },

    #[error(
        "the CI run is of a commit of {head:?}, not of {repository:?}; a branch of a fork never releases"
    )]
    RunFromFork { head: String, repository: String },

    #[error("GITHUB_REF is {git_ref:?}; a tag run needs a tag named v and a version")]
    TagRef { git_ref: String },

    #[error(
        "the tag {tag} names {now} now, and the run started for {planned}; push a new tag rather than move one"
    )]
    TagMoved {
        tag: String,
        planned: String,
        now: String,
    },

    #[error(
        "GITHUB_SHA {sha} names the tag object of the annotated tag {tag}, not its commit; run the release from the commit"
    )]
    TagObject { tag: String, sha: String },

    #[error("this push deleted {git_ref}; a deleted tag never releases")]
    TagDeleted { git_ref: String },

    #[error(
        "the push event is of {event_ref:?}, and GITHUB_REF is {git_ref:?}; they must be the same"
    )]
    EventRef { event_ref: String, git_ref: String },

    #[error("the commit {sha} is not on main of origin; only a commit of main releases")]
    NotOnMain { sha: String },

    #[error("the checkout is at {head}, and the run releases {sha}; check out that commit")]
    HeadNotSource { head: String, sha: String },

    #[error(
        "the checkout is shallow, so git cannot tell whether the commit is on main; check out with fetch-depth: 0"
    )]
    Shallow,

    #[error(
        "cannot fetch from origin: {stderr}; on GitHub, the step needs GH_TOKEN with contents: read, which git reaches through gh"
    )]
    Fetch { stderr: String },

    #[error("a dispatch releases only from main, and this one ran on {git_ref:?}")]
    DispatchNotMain { git_ref: String },

    #[error(
        "GITHUB_REPOSITORY is {value:?}, and it must be owner/name with letters, digits and hyphens in the owner"
    )]
    Repository { value: String },

    #[error(
        "CI run {run} is of the commit {head_sha}, and the release is of {sha}; only a CI run of the exact commit counts"
    )]
    CiOtherCommit {
        run: u64,
        head_sha: String,
        sha: String,
    },

    #[error(
        "CI run {run} has not ended; wait until it passes, then re-run the failed jobs of this release"
    )]
    CiRunning { run: u64 },

    #[error(
        "CI run {run} ended with {conclusion:?}, and only a run that passed releases; re-run all jobs of that run, then the failed jobs of this release"
    )]
    CiRunNotPassed { run: u64, conclusion: String },

    #[error(
        "no push run of ci.yml exists for {sha}; a commit inside a push of several commits has no run of its own, so push a new commit to main and release that"
    )]
    NoCiRun { sha: String },

    #[error(
        "CI run {run} has no job named `ci passed`; a re-run keeps the ci.yml of its commit, so push a new commit to main and release that"
    )]
    CiJobMissing { run: u64 },

    #[error(
        "CI run {run} has two jobs named `ci passed`, and the gate reads one; rename one of them in ci.yml"
    )]
    CiJobTwice { run: u64 },

    #[error(
        "the job `ci passed` of CI run {run} ended with {conclusion:?}; {advice}, then re-run the failed jobs of this release"
    )]
    CiJobNotPassed {
        run: u64,
        conclusion: String,
        advice: &'static str,
    },

    #[error(
        "the commit {sha} is the commit of the newest dev release {tag} ({release}), or an ancestor of it; no older code ships as a newer dev version"
    )]
    OldCommit {
        sha: String,
        tag: String,
        release: String,
    },

    #[error(
        "cannot fetch the tag {tag} of the newest dev release from origin: {stderr}; restore the tag, or delete that release"
    )]
    DevTagMissing { tag: String, stderr: String },

    #[error(
        "the version {version} does not rank above the tag {tag}. Raise the version in Cargo.toml"
    )]
    Order { version: String, tag: String },

    #[error(
        "the tag {tag} is not v and the version {declared} of Cargo.toml; tag the version that Cargo.toml names"
    )]
    TagNotCargo { tag: String, declared: String },

    #[error(
        "the tag {tag} ends in dev.N, which names a build of main; give Cargo.toml a version without dev.N, then tag it"
    )]
    DevTag { tag: String },

    #[error("the release version is not a version: {0}")]
    Version(#[from] tadoru_core::VersionProblem),

    #[error("{0}")]
    ReleaseName(#[from] tadoru_core::ReleaseNameProblem),

    #[error("cannot read the version of the package tadoru from cargo metadata: {detail}")]
    CargoMetadata { detail: String },

    #[error(
        "the variable {name} is {value:?}, and it must be a whole number as GitHub writes it: digits alone, with no leading 0"
    )]
    BadNumber { name: &'static str, value: String },

    #[error("cannot read or write the plan file {path}: {source}")]
    PlanFile {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("{path} is not the JSON of a plan: {source}")]
    PlanJson {
        path: PathBuf,
        source: serde_json::Error,
    },

    #[error(
        "the plan file {path} lies inside the checkout; write it to the temporary directory of the runner"
    )]
    PlanInSource { path: PathBuf },

    #[error(
        "the plan file {path} has `..` or `.` after a directory that does not exist; name the path without them"
    )]
    PlanPath { path: PathBuf },

    #[error("the plan file {path} is a symbolic link; write the plan to a new file")]
    PlanSymlink { path: PathBuf },

    #[error("the checkout {path} is not a directory")]
    NoCheckout { path: PathBuf },

    #[error(
        "{path} is not the top level {top} of its work tree; name the top level of the checkout"
    )]
    CheckoutNotTop { path: PathBuf, top: PathBuf },

    #[error(
        "the checkout has changes or files that git does not ignore ({changes}); build from a clean checkout of the planned commit"
    )]
    CheckoutDirty { changes: String },

    #[error(
        "the plan names the commit {plan}, and the checkout is at {head}; check out the planned commit"
    )]
    PlanOtherCommit { plan: String, head: String },

    #[error(
        "the plan names the Cargo version {plan}, and Cargo.toml of the checkout declares {declared}"
    )]
    PlanOtherCargo { plan: String, declared: String },

    #[error(
        "the plan names the version {plan}, and its Cargo version, kind and run give {expected}"
    )]
    PlanOtherVersion { plan: String, expected: String },

    #[error("the plan names the tag {plan}, and its version gives {expected}")]
    PlanOtherTag { plan: String, expected: String },

    #[error(
        "the plan is of a tag run, and its Cargo version {declared} ends in dev.N, which only a build of main has; this is not a plan that release plan writes"
    )]
    PlanTagDev { declared: String },

    #[error(
        "the plan is of a {kind} run of the tag {tag}, and this run came from the event {event} of {git_ref}; download the plan of this run"
    )]
    PlanOtherEvent {
        kind: &'static str,
        tag: String,
        event: String,
        git_ref: String,
    },

    #[error("the plan names the image {plan}, and the repository of this run gives {expected}")]
    PlanOtherImage { plan: String, expected: String },

    #[error(
        "the plan is of the run {plan}, and this is the run {run}; download the plan of this run"
    )]
    PlanOtherRun { plan: String, run: String },

    #[error(
        "the plan was written by the helper with SHA-256 {plan}, and the helper that runs has {running}; run the helper of the plan job of this run"
    )]
    PlanOtherHelper { plan: String, running: String },

    #[error(
        "the copy {path} of the plan is the plan file itself; name the downloaded release-plan artifact with --plan"
    )]
    PlanCopySame { path: PathBuf },

    #[error("the copy {path} of the plan differs from the plan; the payload is not of this plan")]
    PlanCopyDiffers { path: PathBuf },

    #[error(
        "the output directory {path} lies inside the checkout; write the payload to the temporary directory of the runner"
    )]
    OutInSource { path: PathBuf },

    #[error(
        "the output directory {path} holds files already; name a new or empty directory, so no stale file joins the payload"
    )]
    OutNotEmpty { path: PathBuf },

    #[error(
        "the output directory {path} has `..` or `.` after a directory that does not exist; name the path without them"
    )]
    OutPath { path: PathBuf },

    #[error(
        "release build reads the checkout it starts in, and this is not its top level {top}; start it there"
    )]
    BuildNotTop { top: PathBuf },

    #[error("the build cannot read or write {path}: {source}")]
    BuildFile {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error(
        "cargo would read {path}, a configuration file outside the repository that can change a release; move it away on this machine"
    )]
    CargoConfig { path: PathBuf },

    #[error("{file} at the planned commit names no {key}; the build takes that pin from it")]
    MissingPin {
        file: &'static str,
        key: &'static str,
    },

    #[error(
        "{program} reports {found:?}, and the release needs {pinned}; run `mise install` and install the channel of rust-toolchain.toml"
    )]
    ToolVersion {
        program: String,
        found: String,
        pinned: String,
    },

    #[error(
        "the path {path} holds a space, and RUSTFLAGS splits at spaces; build where the checkout, CARGO_HOME and RUSTUP_HOME have none"
    )]
    SpaceInPath { path: PathBuf },

    #[error("git gave {text:?} as the commit time, and it must be seconds since 1970")]
    CommitTime { text: String },

    #[error(
        "the commit time {time} is later than the clock of this machine ({now}); fix the clock, or release a commit with a correct time"
    )]
    CommitInFuture { time: u64, now: u64 },

    #[error("cannot write {name} into the archive: {source}")]
    ArchiveEntry {
        name: String,
        source: std::io::Error,
    },

    #[error("cannot finish the archive: {source}")]
    ArchiveFinish { source: std::io::Error },

    #[error("the {arch} binary has the {fact} {found:?}, and it must be {expected}")]
    BinaryFact {
        arch: &'static str,
        fact: &'static str,
        found: String,
        expected: &'static str,
    },

    #[error(
        "readelf names no GLIBC_ symbol version that the {arch} binary needs; a release links against glibc, so check the build and the readelf of this machine"
    )]
    BinaryNoGlibc { arch: &'static str },

    #[error(
        "the {arch} binary needs {needs}, above glibc {max}; build with cargo zigbuild for the target with .{max}, and keep the code off newer glibc calls"
    )]
    BinaryGlibc {
        arch: &'static str,
        needs: String,
        max: &'static str,
    },

    #[error(
        "readelf of the {arch} binary cannot be read in full: {why}; a release needs GNU binutils readelf"
    )]
    BinaryNeeds { arch: &'static str, why: String },

    #[error(
        "the {arch} binary needs the shared library {name}, and a release needs glibc's and libgcc_s alone; drop the dependency that links it"
    )]
    BinaryLibrary { arch: &'static str, name: String },

    #[error(
        "this host cannot run the amd64 binary, and a release run on GitHub must check its --version line; build on an x86_64 Linux runner"
    )]
    BinaryVersionUnchecked,

    #[error("the amd64 binary prints {found:?} for --version, and the plan gives {expected:?}")]
    BinaryVersionLine { found: String, expected: String },

    #[error(
        "the payload lacks {missing:?} and holds {extra:?}; it must hold the two archives, tadoru-install.sh, SHA256SUMS, plan.json and the image alone"
    )]
    PayloadFiles {
        missing: Vec<String>,
        extra: Vec<String>,
    },

    #[error("{name} of the payload is not a plain file")]
    PayloadNotFile { name: String },

    #[error("cannot read {path} of the payload: {source}")]
    PayloadFile {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error(
        "SHA256SUMS of the payload is not the list of the sums of its two archives and its install script"
    )]
    PayloadSums,

    #[error(
        "SHA256SUMS of the payload has the SHA-256 {found}, and the build job gave {expected}; the payload is not the one that the build wrote"
    )]
    PayloadSumsDigest { found: String, expected: String },

    #[error(
        "{name} in the {arch} archive differs from {path} of the planned commit; the payload is not the one that the build wrote"
    )]
    ArchiveFileChanged {
        arch: &'static str,
        name: &'static str,
        path: String,
    },

    #[error(
        "{name} of the payload differs from {path} of the planned commit; the payload is not the one that the build wrote"
    )]
    PayloadFileChanged {
        name: &'static str,
        path: &'static str,
    },

    #[error("cannot read the archive {archive}: {source}")]
    ArchiveRead {
        archive: String,
        source: std::io::Error,
    },

    #[error("the archive {archive} holds {found}, and it must hold {expected}, in that order")]
    ArchiveFiles {
        archive: String,
        found: String,
        expected: String,
    },

    #[error("{name} in the archive {archive} has {found}, and it must have {expected}")]
    ArchiveFileFacts {
        archive: String,
        name: &'static str,
        found: String,
        expected: String,
    },

    #[error(
        "the archive {archive} holds the right files, and is not the archive that release build writes of them, byte for byte"
    )]
    ArchiveNotCanonical { archive: String },

    #[error(
        "the image of the payload has the digest {found}, and the build job gave {expected}; the image is not the one that the build exported"
    )]
    ImageDigest { found: String, expected: String },

    #[error("cannot read {what}: {source}")]
    ImageRead {
        what: String,
        source: std::io::Error,
    },

    #[error(
        "the image archive holds the entry {name:?}, and an OCI layout holds oci-layout, index.json and blobs/sha256/ alone, each once"
    )]
    ImageEntry { name: String },

    #[error("the image archive lacks {name}; export the image with --output type=oci")]
    ImageMissing { name: &'static str },

    #[error("oci-layout of the image names the layout version {found:?}, and it must be 1.0.0")]
    ImageLayout { found: String },

    #[error("{name} of the image is not the JSON of its OCI type: {source}")]
    ImageJson {
        name: String,
        source: serde_json::Error,
    },

    #[error("the blob {name} of the image does not have the digest of its name")]
    ImageBlobDigest { name: String },

    #[error("the image names the blob {digest}, and the archive does not hold it")]
    ImageBlobMissing { digest: String },

    #[error("the image names the blob {digest} of {size} bytes, and the blob has {found}")]
    ImageBlobSize {
        digest: String,
        size: u64,
        found: usize,
    },

    #[error("the image archive holds the blob {digest}, which no descriptor names")]
    ImageBlobUnnamed { digest: String },

    #[error(
        "index.json of the image names a {found}, and it must name one image index; build linux/amd64 and linux/arm64 in one buildx build"
    )]
    ImageTop { found: String },

    #[error(
        "index.json of the image names {count} descriptors, and it must name one; export the image with one name at most"
    )]
    ImageTopCount { count: usize },

    #[error("{name} of the image has the schema version {found}, and it must be 2")]
    ImageSchema { name: String, found: u64 },

    #[error("the blob {digest} of the image has the media type {found}, and it must be {expected}")]
    ImageMediaType {
        digest: String,
        found: String,
        expected: String,
    },

    #[error(
        "the image index names the attestation manifest {digest}, which a release does not publish; build with --provenance=false --sbom=false"
    )]
    ImageAttestation { digest: String },

    #[error(
        "the image index names the platforms {found}, and it must name linux/amd64 and linux/arm64 alone"
    )]
    ImagePlatforms { found: String },

    #[error("the config of the {arch} image names the platform {found}")]
    ImageConfig { arch: &'static str, found: String },

    #[error(
        "the last layer of the {arch} image holds {found}; it must hold usr/, usr/bin/ and the file usr/bin/tadoru alone, in ustar headers, as one COPY of the binary as the last step of the build writes it"
    )]
    ImageBinaryLayer { arch: &'static str, found: String },

    #[error(
        "layer {layer} of the {arch} image is not a tar that the check and a container runtime read the same: {why}"
    )]
    ImageTar {
        arch: &'static str,
        layer: usize,
        why: String,
    },

    #[error("the entry {name:?} of layer {layer} of the {arch} image is refused: {why}")]
    ImageLayerEntry {
        arch: &'static str,
        layer: usize,
        name: String,
        why: &'static str,
    },

    #[error("rootfs of the config of the {arch} image is refused: {why}")]
    ImageRootfs { arch: &'static str, why: String },

    #[error(
        "layer {layer} of the {arch} image has the diff ID {found}, and the config names {expected}"
    )]
    ImageDiffId {
        arch: &'static str,
        layer: usize,
        found: String,
        expected: String,
    },

    #[error(
        "/usr/bin/tadoru in the {arch} image has {found}, and it must have mode 755 and owner 0:0"
    )]
    ImageBinaryFacts { arch: &'static str, found: String },

    #[error(
        "/usr/bin/tadoru in the {arch} image has the capabilities {found}, and it must have cap_net_bind_service=+ep alone; run setcap in a stage of the build platform"
    )]
    ImageCapability { arch: &'static str, found: String },

    #[error(
        "/usr/bin/tadoru in the {arch} image differs from the binary of the {arch} archive; the image must take the binaries of the release build"
    )]
    ImageBinaryDiffers { arch: &'static str },

    #[error(
        "{value:?} is not a digest; GitHub and the registry write sha256: and 64 hexadecimal digits"
    )]
    BadDigest { value: String },

    #[error(
        "{count} releases name the tag {tag} (ids {list}); check which of them a release run made, and that no run is publishing the others, then delete the others and re-run the failed jobs",
        count = .ids.len(),
        list = crate::publication::ids(.ids)
    )]
    ReleaseTwice {
        tag: String,
        ids: Vec<crate::publication::ReleaseId>,
    },

    #[error(
        "the list of releases gives the release with the id {id} twice, so it is not one picture of GitHub, and the floor of pruning cannot be read from it; re-run the failed jobs"
    )]
    ReleaseIdTwice { id: crate::publication::ReleaseId },

    #[error(
        "pruning stops before any deletion: {detail}, so the lists are not one picture of GitHub; re-run the failed jobs"
    )]
    PruneList { detail: String },

    #[error("the release {tag} is published and checked, and pruning failed: {source}")]
    PruneFailed { tag: String, source: Box<Error> },

    #[error(
        "pruning cannot delete images of this repository: {detail}. Unlink the package from the other repository and give this repository the admin role on it; until then no deletion runs"
    )]
    PrunePackage { detail: String },

    #[error(
        "pruning stops before it deletes more of {tag}: {detail}. Its lists no longer show GitHub as it is; check the version on GitHub, then re-run the failed jobs"
    )]
    PruneStale { tag: String, detail: String },

    #[error(
        "the list of tags names {tag} twice, so it does not say which commit the tag names; re-run the failed jobs, and if this stays, check the tags of the repository on GitHub"
    )]
    TagTwice { tag: String },

    #[error(
        "the tag {tag} that started this run is gone, and a tag run never makes its own tag; check who deleted it after the run started. To release {sha}, push the tag again at that commit, then re-run the failed jobs"
    )]
    TagGone { tag: String, sha: String },

    #[error("the payload gives no set of release assets that can be published: {detail}")]
    ExpectedAssets { detail: String },

    #[error(
        "the dev version {version} has the run number {number}, below {floor}, the lowest of the {kept} dev releases that stay; pruning removes it, so it is never made again. The next build of main makes a new version",
        kept = crate::gate::KEPT_DEV_RELEASES
    )]
    BelowFloor {
        version: String,
        number: u64,
        floor: u64,
    },

    #[error(
        "GitHub gave the comparison status {status:?}, and only identical, behind, ahead and diverged are known; re-run the failed jobs, and if this stays, check the compare API of GitHub"
    )]
    CompareStatus { status: String },

    #[error(
        "the newest dev release {tag} has no single tag in the repository, so the run cannot find its commit; check who changed the tag, then create it again at the commit of that release and re-run the failed jobs"
    )]
    DevTagGone { tag: String },

    #[error(
        "the tag {tag} names the commit {commit}, and this run releases {sha}; a tag never moves, so this run cannot finish. A raised version in Cargo.toml, or the next build of main, makes a new release"
    )]
    TagElsewhere {
        tag: String,
        commit: String,
        sha: String,
    },

    #[error(
        "the tag {tag} is at {sha} and no published release holds it, and a build of main makes its own tag; check who made the tag and that no release run is publishing it, then delete the tag and re-run the failed jobs"
    )]
    TagWithoutRelease { tag: String, sha: String },

    #[error(
        "the release {tag} (id {id}) is published, and the repository has no tag {tag}; check who deleted the tag, then create it again at {sha} and re-run the failed jobs"
    )]
    PublishedNoTag {
        tag: String,
        id: crate::publication::ReleaseId,
        sha: String,
    },

    #[error(
        "the published release {tag} (id {id}) has prerelease {found}, and this version needs {expected}; check the release on GitHub, correct the mark by hand, then re-run the failed jobs"
    )]
    PublishedMarks {
        tag: String,
        id: crate::publication::ReleaseId,
        found: bool,
        expected: bool,
    },

    #[error(
        "the published release {tag} (id {id}) holds {asset} as {found}, and this run made {expected}; a published release is never replaced, so this run cannot finish. A raised version in Cargo.toml, or the next build of main, makes a new release"
    )]
    PublishedDiffers {
        tag: String,
        id: crate::publication::ReleaseId,
        asset: String,
        found: String,
        expected: String,
    },

    #[error(
        "the draft release {tag} (id {id}) targets {target}, and this run releases {sha}; check that no release run is publishing that draft, then delete it and re-run the failed jobs"
    )]
    DraftElsewhere {
        tag: String,
        id: crate::publication::ReleaseId,
        target: String,
        sha: String,
    },

    #[error(
        "the draft release {tag} (id {id}) holds {asset} as {found}, and this run made {expected}; check that no release run is publishing that draft, then delete it and re-run the failed jobs"
    )]
    DraftDiffers {
        tag: String,
        id: crate::publication::ReleaseId,
        asset: String,
        found: String,
        expected: String,
    },

    #[error(
        "the image {image}:{version} has the digest {found}, and this run built {expected}; an image tag is never replaced, so this run cannot finish. A raised version in Cargo.toml, or the next build of main, makes a new image"
    )]
    ImageOther {
        image: String,
        version: String,
        found: String,
        expected: String,
    },

    #[error(
        "cannot read the image {reference} from the registry, skopeo ended with {answer}; this is not a missing image, so publication stops. Check the login of skopeo to ghcr.io and the access of this repository to the package, then re-run the failed jobs"
    )]
    RegistryRead { reference: String, answer: String },

    #[error(
        "skopeo read the image {reference} and gave no manifest; re-run the failed jobs, and if this stays, check the package on GitHub"
    )]
    RegistryEmpty { reference: String },

    #[error(
        "skopeo --version did not answer, it ended with {answer}; check that skopeo runs on this runner, then re-run the failed jobs"
    )]
    SkopeoFailed { answer: String },

    #[error(
        "skopeo --version gave {found:?}, and the publish job supports {expected:?} alone, whose errors were tested; install that version"
    )]
    SkopeoVersion { found: String, expected: String },

    #[error(
        "after publication, GitHub does not show the release {tag} as published; check the release on GitHub, then re-run the failed jobs"
    )]
    NotPublished { tag: String },

    #[error(
        "after publication, the release {tag} still needs: {steps}; check the release and the image on GitHub, then re-run the failed jobs"
    )]
    PublishedIncomplete { tag: String, steps: String },

    #[error("{name} of the payload is larger than {limit} bytes")]
    PayloadTooLarge { name: String, limit: u64 },

    #[error("cannot make the private copy {path} of the payload: {source}")]
    StagingDir {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error(
        "cannot read {what} from GitHub, the last answer was {answer}; the run read again until its time ran out, and a failed read never counts as missing. Re-run the failed jobs"
    )]
    ReadFailed { what: String, answer: String },

    #[error(
        "GitHub refused to read {what}: {answer}; another try gives the same answer. Check the permissions of the token of the publish job, then re-run the failed jobs"
    )]
    GithubRefused { what: String, answer: String },

    #[error(
        "GitHub has no {what} ({answer}); it was deleted, or it never existed. Check it on GitHub, then re-run the failed jobs"
    )]
    GithubNotFound { what: String, answer: String },

    #[error(
        "gh could not give {what}: {answer}; another try gives the same answer, so the run stops. Check that the job runs gh 2.104.0 or later, logged in through GH_TOKEN"
    )]
    GhUnusable { what: String, answer: String },

    #[error(
        "GitHub asks to wait {wait} s before the next request, while reading {what}, and the run has {left} s left for it; the run stops without another request. Re-run the failed jobs after the wait"
    )]
    RateLimited { what: String, wait: u64, left: u64 },

    #[error(
        "GitHub and the registry did not show what the run waits for within {seconds} s: {reason}. Re-run the failed jobs after a few minutes"
    )]
    Unsettled { reason: String, seconds: u64 },

    #[error("GitHub gave {count} answers to {what}, and one was expected")]
    GhCount { what: String, count: usize },

    #[error(
        "GitHub gave the upload URL {url:?}, and this run uploads only to {expected}; check the release on GitHub, then re-run the failed jobs"
    )]
    UploadUrl { url: String, expected: String },

    #[error("cannot write the request file {path}: {detail}")]
    Request { path: PathBuf, detail: String },

    #[error(
        "the release with the id {id} is no longer the draft that the run decided on: {detail}. A list of GitHub may lag behind a write, so the run writes nothing more; re-run the failed jobs after a few minutes"
    )]
    StaleDraft {
        id: crate::publication::ReleaseId,
        detail: String,
    },

    #[error(
        "GitHub holds the published release {tag} (id {id}), which the list of releases did not show; the list lags behind, so the run makes no second release. Re-run the failed jobs after a few minutes"
    )]
    StaleList {
        tag: String,
        id: crate::publication::ReleaseId,
    },

    #[error(
        "the step '{step}' failed ({answer}), and GitHub does not show it done; this run writes nothing more. Re-run the failed jobs: the rerun reads GitHub again and writes only what is missing.{hint}"
    )]
    WriteFailed {
        step: String,
        answer: String,
        hint: String,
    },

    #[error(
        "the step '{step}' gave no answer that it is done ({answer}), and GitHub shows it done; re-run the failed jobs to finish"
    )]
    WriteUnanswered { step: String, answer: String },

    #[error(
        "the step '{step}' failed ({answer}), and the run could not read what GitHub holds after it: {read}. Nothing is known of the step; re-run the failed jobs, which read GitHub again first"
    )]
    WriteUnknown {
        step: String,
        answer: String,
        read: String,
    },

    #[error(
        "the step '{step}' ended without an error, and after {seconds} s GitHub or the registry does not show it; this run writes nothing more, so the step is never made twice. Wait a few minutes, then re-run the failed jobs"
    )]
    WriteUnseen { step: String, seconds: u64 },

    #[error(
        "after the step '{step}', GitHub or the registry holds {found}, which is not what this run wrote; check the release and the image on GitHub before anything else"
    )]
    WriteConflict { step: String, found: String },

    #[error(
        "the final stage found steps that the draft stage did not finish: {steps}; re-run the failed jobs"
    )]
    StageIncomplete { steps: String },

    #[error(
        "publication stopped after the uploads on purpose (stop_after_upload, attempt 1); re-run the failed jobs to finish it with the same artifacts"
    )]
    StoppedAfterUpload,

    #[error(
        "--stop-after-upload belongs to a run by hand, and this run is a {event}; run it by hand to prove the recovery"
    )]
    StopNotByHand { event: String },

    #[error("--stop-after-upload belongs to the draft stage, not to the final one")]
    StopOnFinal,

    #[error("publication met a state it should never reach: {detail}")]
    Internal { detail: String },

    #[error("gh api {endpoint} did not give the expected JSON: {source}")]
    GhJson {
        endpoint: String,
        source: serde_json::Error,
    },

    #[error("cannot wait for {program}: {source}")]
    Wait {
        program: String,
        source: std::io::Error,
    },

    #[error("{program} ran, and {detail}")]
    Output { program: String, detail: String },

    #[error("cannot start {program}: {source}")]
    Start {
        program: String,
        source: std::io::Error,
    },

    #[error("{command} failed with {status}: {stderr}")]
    Command {
        command: String,
        status: String,
        stderr: String,
    },
}
