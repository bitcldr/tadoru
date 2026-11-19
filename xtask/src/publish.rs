//! The reads of `release publish`, "Publication" in `docs/18-ops-polish/01-packaging-final.md`:
//! what GitHub and the registry hold for the planned release, read through `gh api --include` and
//! `skopeo`, with one deadline for each phase and bounded retries. A read that fails is read
//! again until the phase ends, and then stops the run. It never counts as an empty list or as a
//! missing image. Every program runs through `Outside`, so the tests run the same code against
//! fakes and a clock of their own.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::error::Error;
use crate::event::Sha;
use crate::github::{self, Answer};
use crate::plan::Plan;
use crate::publication::{
    Ancestry, Asset, ImageTag, Own, Relation, Release, ReleaseId, TagAt, own_release,
};
use crate::registry;
use crate::run::{self, Attempt, Limits, Vars};

pub mod flow;
pub mod prune;
mod write;

/// A program that publication runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    Gh,
    Skopeo,
}

/// The paths of the programs, `gh` and `skopeo` from `PATH` in the publish job.
pub struct Programs {
    pub gh: PathBuf,
    pub skopeo: PathBuf,
}

impl Programs {
    /// Runs `program` with `args` until `deadline`, keeping at most `limits` of its output.
    /// skopeo runs in the C locale. Nothing here reads a token: gh reads `GH_TOKEN`, and skopeo
    /// its auth file.
    pub fn run(
        &self,
        program: Program,
        args: &[String],
        deadline: Duration,
        limits: Limits,
    ) -> Result<Attempt, Error> {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let command = match program {
            Program::Gh => run::command(Path::new("."), &self.gh, &args, Vars::Add(&[])),
            Program::Skopeo => registry::skopeo(&self.skopeo, &args),
        };
        run::attempt(command, deadline, limits)
    }
}

/// Runs a program with its arguments, a deadline and limits on its output.
pub type Run<'a> = dyn FnMut(Program, &[String], Duration, Limits) -> Result<Attempt, Error> + 'a;

/// The world outside the xtask: the programs, the clock and the pause. A test passes fakes.
pub struct Outside<'a> {
    pub run: &'a mut Run<'a>,
    pub now: &'a dyn Fn() -> Instant,
    /// The time of this machine in seconds since 1970, for a rate limit whose answer has no date.
    pub wall: &'a dyn Fn() -> u64,
    pub sleep: &'a dyn Fn(Duration),
}

/// The time that the reads of publication may take.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// The most that one command may take, cut to the time left in its phase.
    pub command: Duration,
    /// The first read of a stage, and a comparison of commits.
    pub first: Duration,
    /// A read after a write, and the check after publication.
    pub settle: Duration,
    /// The first pause after a read that failed. Each next pause doubles, up to `backoff_max`.
    pub backoff: Duration,
    pub backoff_max: Duration,
    /// The deletions of pruning, after its reads. A version starts only where the time left
    /// holds its worst case, `prune::version_time`.
    pub prune: Duration,
}

/// The budget of the publish job.
pub const BUDGET: Budget = Budget {
    command: Duration::from_secs(60),
    first: Duration::from_secs(300),
    settle: Duration::from_secs(120),
    backoff: Duration::from_secs(2),
    backoff_max: Duration::from_secs(30),
    prune: Duration::from_secs(1800),
};

/// The output kept of a read of a list: 100 items of a page, as projected, with the headers.
const LIST: Limits = Limits {
    stdout: 16 << 20,
    stderr: 64 << 10,
};

/// The output kept of a read of one item.
const ONE: Limits = Limits {
    stdout: 1 << 20,
    stderr: 64 << 10,
};

/// The fields of a release that the decision reads, and no body.
const RELEASE_FIELDS: &str = "{id, tag_name, draft, prerelease, target_commitish}";
const ASSET_FIELDS: &str = "{id, name, state, digest}";
/// A tag with the commit it names, also for an annotated tag (E3).
const TAG_FIELDS: &str = "{name, commit: {sha: .commit.sha}}";

/// What a judge says of an observation.
#[derive(Debug)]
pub enum Outcome {
    /// It is what the phase waits for.
    Accept,
    /// Not yet: read again while the phase lasts. The reason names what is still missing.
    Wait(String),
    /// It refuses the run, and no later read changes that.
    Refuse(Error),
}

/// What GitHub and the registry hold for the release of the plan, from one round of reads.
#[derive(Debug, Clone)]
pub struct Observation {
    /// Every release, drafts included.
    pub releases: Vec<Release>,
    /// The assets of the release of the planned tag, empty where there is none.
    pub assets: Vec<Asset>,
    pub tags: Vec<TagAt>,
    pub image: ImageTag,
}

impl Observation {
    /// The release of the planned tag and its assets.
    pub fn own(&self, plan: &Plan) -> Result<Option<Own<'_>>, Error> {
        let release = own_release(plan, &self.releases)?;
        Ok(release.map(|release| Own {
            release,
            assets: &self.assets,
        }))
    }
}

/// A release read by its ID.
#[derive(Debug, Clone, Deserialize)]
pub struct ById {
    #[serde(flatten)]
    pub release: Release,
    /// The template of the URL of its uploads, as GitHub gives it.
    pub upload_url: String,
    pub assets: Vec<Asset>,
}

/// The end of the wait of a rate limit.
#[derive(Debug, Clone, Copy)]
enum Cooldown {
    Until(Instant),
    /// Past any time that the clock can hold: no request again in this run.
    Beyond,
}

/// A read that failed once.
enum Miss {
    /// Read again while the phase lasts. The error is the answer if the phase ends.
    Again(Error),
    /// Stop now.
    Stop(Error),
}

/// The reads of one publish run of one plan.
pub struct Reader<'r, 'a> {
    outside: &'r mut Outside<'a>,
    plan: &'r Plan,
    repository: &'r str,
    budget: Budget,
    /// The wait of the last rate limit of GitHub: no request before it ends.
    cooldown: Option<Cooldown>,
    /// Whether skopeo was found to be the supported one.
    skopeo_checked: bool,
    /// When the last write ended, or the run started: the next write starts `PACE` after it.
    last_write: Option<Instant>,
}

impl<'r, 'a> Reader<'r, 'a> {
    pub fn new(
        outside: &'r mut Outside<'a>,
        plan: &'r Plan,
        repository: &'r str,
        budget: Budget,
    ) -> Self {
        // The first write waits `PACE` from the start of the run too, so a write of the stage
        // before, in another process, keeps its distance.
        let started = (outside.now)();
        Self {
            outside,
            plan,
            repository,
            budget,
            cooldown: None,
            skopeo_checked: false,
            last_write: Some(started),
        }
    }

    /// Reads every release, the assets of the release of the planned tag, every tag and the image
    /// tag, again and again for at most `length`, until `judge` accepts what it reads.
    pub fn observe(
        &mut self,
        length: Duration,
        judge: impl Fn(&Observation) -> Outcome,
    ) -> Result<Observation, Error> {
        let seconds = length.as_secs();
        self.until(length, |reader, until| {
            let observation = reader.observation(until)?;
            match judge(&observation) {
                Outcome::Accept => Ok(observation),
                Outcome::Wait(reason) => Err(Miss::Again(Error::Unsettled { reason, seconds })),
                Outcome::Refuse(error) => Err(Miss::Stop(error)),
            }
        })
    }

    /// G8: how `head` stands to `base`, from `compare/{base}...{head}`. Both come from
    /// `Decision::Compare`, never from `GITHUB_SHA`.
    pub fn relation(&mut self, base: &Sha, head: &Sha) -> Result<Ancestry, Error> {
        #[derive(Deserialize)]
        struct Status {
            status: Relation,
        }
        let what = format!("the comparison of {} and {}", base.as_str(), head.as_str());
        let endpoint = format!(
            "repos/{}/compare/{}...{}?per_page=1",
            self.repository,
            base.as_str(),
            head.as_str()
        );
        // `--jq` prints a string without quotes, so the filter keeps an object.
        let args = gh_args(false, &endpoint, "{status}");
        let length = self.budget.first;
        let status: Status =
            self.until(length, |reader, until| reader.gh_one(until, &what, &args))?;
        Ok(Ancestry {
            base: base.clone(),
            head: head.clone(),
            relation: status.status,
        })
    }

    /// One release, read by its ID, with its assets and the URL of its uploads.
    pub fn release(&mut self, id: ReleaseId) -> Result<ById, Error> {
        let what = format!("the release with the id {id}");
        let endpoint = format!("repos/{}/releases/{id}", self.repository);
        let filter =
            format!("{RELEASE_FIELDS} + {{upload_url, assets: [.assets[] | {ASSET_FIELDS}]}}");
        let args = gh_args(false, &endpoint, &filter);
        let length = self.budget.settle;
        self.until(length, |reader, until| reader.gh_one(until, &what, &args))
    }

    /// Whether GitHub holds a published release of `tag`, read by its tag. A draft is not found
    /// this way: GitHub answers 404 for it as for no release.
    pub fn release_by_tag(&mut self, tag: &str) -> Result<Option<ReleaseId>, Error> {
        #[derive(Deserialize)]
        struct Found {
            id: ReleaseId,
        }
        let what = format!("the release of the tag {tag}");
        let endpoint = format!("repos/{}/releases/tags/{tag}", self.repository);
        let args = gh_args(false, &endpoint, "{id}");
        let length = self.budget.settle;
        match self.until(length, |reader, until| {
            reader.gh_one::<Found>(until, &what, &args)
        }) {
            Ok(found) => Ok(Some(found.id)),
            Err(Error::GithubNotFound { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Runs `once` until it gives a value, stops, or the phase of `length` ends. A pause follows
    /// each try that failed. It doubles from the first pause up to the last, with a fixed spread,
    /// and it never passes the end of the phase.
    fn until<T>(
        &mut self,
        length: Duration,
        mut once: impl FnMut(&mut Self, Instant) -> Result<T, Miss>,
    ) -> Result<T, Error> {
        let until = (self.outside.now)() + length;
        let mut tries: u32 = 0;
        loop {
            let last = match once(self, until) {
                Ok(found) => return Ok(found),
                Err(Miss::Stop(error)) => return Err(error),
                Err(Miss::Again(error)) => error,
            };
            tries += 1;
            let pause = pause(&self.budget, tries);
            if (self.outside.now)() + pause >= until {
                return Err(last);
            }
            (self.outside.sleep)(pause);
        }
    }

    /// One round of reads. Its parts are not one snapshot of GitHub: one writer, the run itself,
    /// writes nothing while it reads.
    fn observation(&mut self, until: Instant) -> Result<Observation, Miss> {
        let repository = self.repository;
        let endpoint = format!("repos/{repository}/releases?per_page=100");
        let filter = format!(".[] | {RELEASE_FIELDS}");
        let releases: Vec<Release> = self.gh(
            until,
            "the releases",
            &gh_args(true, &endpoint, &filter),
            LIST,
        )?;
        let own = own_release(self.plan, &releases).map_err(Miss::Stop)?;
        let assets = match own {
            Some(release) => {
                let what = format!("the assets of the release {}", release.id);
                let endpoint = format!(
                    "repos/{repository}/releases/{}/assets?per_page=100",
                    release.id
                );
                let filter = format!(".[] | {ASSET_FIELDS}");
                self.gh(until, &what, &gh_args(true, &endpoint, &filter), LIST)?
            }
            None => Vec::new(),
        };
        let endpoint = format!("repos/{repository}/tags?per_page=100");
        let filter = format!(".[] | {TAG_FIELDS}");
        let tags: Vec<TagAt> =
            self.gh(until, "the tags", &gh_args(true, &endpoint, &filter), LIST)?;
        let image = self.image(until)?;
        Ok(Observation {
            releases,
            assets,
            tags,
            image,
        })
    }

    /// The deadline of the next command: its own limit, cut to the time left in the phase. None
    /// where the phase has ended.
    fn deadline(&self, until: Instant) -> Option<Duration> {
        let left = until.saturating_duration_since((self.outside.now)());
        (!left.is_zero()).then(|| left.min(self.budget.command))
    }

    /// One command of `gh api --include` that gives a stream of JSON values. A rate limit sets
    /// the wait before the next request to GitHub, of any read. A wait past the end of the phase
    /// stops the run without another request.
    fn gh<T: DeserializeOwned>(
        &mut self,
        until: Instant,
        what: &str,
        args: &[String],
        limits: Limits,
    ) -> Result<Vec<T>, Miss> {
        let left = |now: Instant| until.saturating_duration_since(now).as_secs();
        let now = (self.outside.now)();
        let wait = match self.cooldown {
            Some(Cooldown::Until(end)) if end > now && end <= until => {
                (self.outside.sleep)(end - now);
                None
            }
            Some(Cooldown::Until(end)) if end > now => Some((end - now).as_secs()),
            Some(Cooldown::Beyond) => Some(u64::MAX),
            _ => None,
        };
        if let Some(wait) = wait {
            return Err(Miss::Stop(Error::RateLimited {
                what: what.to_owned(),
                wait,
                left: left(now),
            }));
        }
        let failed = |answer: String| Error::ReadFailed {
            what: what.to_owned(),
            answer,
        };
        let Some(deadline) = self.deadline(until) else {
            return Err(Miss::Again(failed("no time left".to_owned())));
        };
        let attempt =
            (self.outside.run)(Program::Gh, args, deadline, limits).map_err(Miss::Stop)?;
        let what = what.to_owned();
        match github::answer(&attempt, (self.outside.wall)()) {
            Answer::Done(text) => serde_json::Deserializer::from_str(&text)
                .into_iter()
                .collect::<Result<_, _>>()
                .map_err(|source| {
                    let endpoint = args.iter().find(|arg| arg.starts_with("repos/"));
                    Miss::Stop(Error::GhJson {
                        endpoint: endpoint.cloned().unwrap_or(what),
                        source,
                    })
                }),
            Answer::Again(answer) => Err(Miss::Again(failed(answer))),
            Answer::Limited { wait, detail: _ } => {
                let now = (self.outside.now)();
                // A wait past what a clock holds is a wait past the phase.
                let cooldown = now.checked_add(wait);
                self.cooldown = Some(cooldown.map_or(Cooldown::Beyond, Cooldown::Until));
                match cooldown {
                    Some(cooldown) if cooldown <= until => Err(Miss::Again(failed(format!(
                        "a rate limit of {} s",
                        wait.as_secs()
                    )))),
                    _ => Err(Miss::Stop(Error::RateLimited {
                        what,
                        wait: wait.as_secs(),
                        left: left(now),
                    })),
                }
            }
            Answer::Refused {
                status: 404,
                detail,
            } => Err(Miss::Stop(Error::GithubNotFound {
                what,
                answer: detail,
            })),
            Answer::Refused { detail, .. } => Err(Miss::Stop(Error::GithubRefused {
                what,
                answer: detail,
            })),
            Answer::Unusable(answer) => Err(Miss::Stop(Error::GhUnusable { what, answer })),
        }
    }

    /// As `gh`, for a read that gives exactly one value.
    fn gh_one<T: DeserializeOwned>(
        &mut self,
        until: Instant,
        what: &str,
        args: &[String],
    ) -> Result<T, Miss> {
        let mut found: Vec<T> = self.gh(until, what, args, ONE)?;
        match found.len() {
            1 => Ok(found.remove(0)),
            count => Err(Miss::Stop(Error::GhCount {
                what: what.to_owned(),
                count,
            })),
        }
    }

    /// C7: the image tag of the version, after the check of the skopeo version, once per run. A
    /// failed read is read again, and its last answer stays a C7 refusal. An output past its
    /// limit is not read again: another try gives the same output.
    fn image(&mut self, until: Instant) -> Result<ImageTag, Miss> {
        let plan = self.plan;
        if !self.skopeo_checked {
            let deadline = self.deadline(until).ok_or_else(|| {
                Miss::Again(Error::ReadFailed {
                    what: "the version of skopeo".to_owned(),
                    answer: "no time left".to_owned(),
                })
            })?;
            let args = registry::VERSION_ARGS.map(str::to_owned);
            let attempt = (self.outside.run)(Program::Skopeo, &args, deadline, registry::LIMITS)
                .map_err(Miss::Stop)?;
            registry::check_version(&attempt).map_err(Miss::Stop)?;
            self.skopeo_checked = true;
        }
        let Some(deadline) = self.deadline(until) else {
            return Err(Miss::Again(Error::ReadFailed {
                what: format!("the image {}:{}", plan.image, plan.version),
                answer: "no time left".to_owned(),
            }));
        };
        let args = registry::inspect_args(&plan.image, &plan.version);
        let attempt = (self.outside.run)(Program::Skopeo, &args, deadline, registry::LIMITS)
            .map_err(Miss::Stop)?;
        let read = registry::read_tag(&plan.image, &plan.version, &attempt);
        match (read, &attempt) {
            (Ok(tag), _) => Ok(tag),
            (Err(error), Attempt::TooLong { .. }) => Err(Miss::Stop(error)),
            // A refusal of the login comes again on every try.
            (Err(error), _) if registry::refused(&attempt) => Err(Miss::Stop(error)),
            (Err(error @ (Error::RegistryRead { .. } | Error::RegistryEmpty { .. })), _) => {
                Err(Miss::Again(error))
            }
            (Err(error), _) => Err(Miss::Stop(error)),
        }
    }
}

/// The arguments of `gh api --include`, every page where `paginate`.
fn gh_args(paginate: bool, endpoint: &str, filter: &str) -> Vec<String> {
    let mut args = vec!["api".to_owned(), "--include".to_owned()];
    if paginate {
        args.push("--paginate".to_owned());
    }
    args.extend([endpoint.to_owned(), "--jq".to_owned(), filter.to_owned()]);
    args
}

/// The pause after the try `tries` that failed: the first pause doubled for each earlier try, up
/// to the last pause, then spread over 75 % to 125 % by the number of the try.
fn pause(budget: &Budget, tries: u32) -> Duration {
    let doubled = budget
        .backoff
        .saturating_mul(1 << tries.saturating_sub(1).min(16))
        .min(budget.backoff_max);
    let spread = 75 + (tries.wrapping_mul(37) % 51);
    doubled * spread / 100
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    use sha2::{Digest as _, Sha256};

    use serde_json::{Value, json};

    use super::*;
    use crate::github::page;
    use crate::plan::Kind;
    use crate::publication::Digest;

    pub(super) const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    pub(super) const BASE: &str = "fedcba9876543210fedcba9876543210fedcba98";
    pub(super) const REPO: &str = "bitcldr/tadoru";
    pub(super) const VERSION: &str = "0.1.0-dev.42";
    pub(super) const IMAGE: &str = "ghcr.io/bitcldr/tadoru";
    pub(super) const DATE: &str = "Date: Wed, 18 Nov 2026 17:46:39 GMT";
    /// The time of this machine in the tests: the date of `DATE`.
    pub(super) const WALL: u64 = 1_795_023_999;

    pub(super) fn plan() -> Plan {
        Plan {
            sha: Sha::read("sha", SHA).expect("sha"),
            kind: Kind::Main,
            tag: format!("v{VERSION}"),
            version: VERSION.to_owned(),
            cargo_version: "0.1.0".to_owned(),
            image: IMAGE.to_owned(),
            notes_from: None,
            run_id: 9000,
            run_number: 42,
            helper_sha256: "0".repeat(64),
        }
    }

    /// GitHub and the registry as the reads and the writes see them, with answers scripted ahead
    /// of their state, faults of the writes, and reads that lag behind a write.
    #[derive(Default)]
    pub(super) struct Hub {
        /// Each release as the projection of the list gives it.
        pub(super) releases: Vec<Value>,
        /// Each asset with the ID of its release.
        pub(super) assets: Vec<(u64, Value)>,
        pub(super) tags: Vec<Value>,
        /// The stored bytes of the image index, or none for a missing tag.
        pub(super) image: Option<Vec<u8>>,
        /// `{base}...{head}` and its status.
        pub(super) relations: Vec<(String, &'static str)>,
        /// Answers given in place of the state, to the first call whose words hold the key.
        pub(super) script: VecDeque<(&'static str, Attempt)>,
        /// Every call: the program, its arguments, and its deadline.
        pub(super) calls: Vec<(Program, Vec<String>, Duration)>,
        /// The time of the clock at which each call started.
        pub(super) starts: Vec<Duration>,
        /// The time that each call takes.
        pub(super) cost: Duration,
        /// Faults of the writes, to the first write whose words hold the key.
        pub(super) faults: VecDeque<(&'static str, Fault)>,
        /// The ID of the next release or asset.
        pub(super) next_id: u64,
        /// What a new draft names as its target, where GitHub would not echo the commit.
        pub(super) create_target: Option<String>,
        /// The clock of the fake, which goes on from one run to the next.
        pub(super) clock: Duration,
        /// Whether the runner fails after the program ran: a pipe that broke.
        pub(super) runner_error: bool,
        /// The time that each write takes.
        pub(super) write_cost: Duration,
        /// How many reads of the image after a push still find it missing.
        pub(super) image_lag: u32,
        /// How many reads of the list of releases after a new draft still miss it.
        pub(super) list_lag: u32,
        /// How many reads of the tags after a publication still miss its new tag.
        pub(super) tag_lag: u32,
        /// Lists of releases and of assets that the next reads of lists give in place of the
        /// state, and how many reads of the releases they last.
        pub(super) stale: Option<Stale>,
        /// Tags that replace the tags after this many reads of them.
        pub(super) tags_after: Option<(u32, Vec<Value>)>,
        /// An asset name that the lists of assets leave out, after this many reads of them, for
        /// this many reads: a list that drops an asset it showed before.
        pub(super) flap: Option<(String, u32, u32)>,
        /// Whether every read of GitHub fails with a 401 once a write was tried.
        pub(super) break_reads_after_write: bool,
        pub(super) hidden_image: u32,
        pub(super) hidden_release: Option<(u64, u32)>,
        pub(super) hidden_tag: Option<(String, u32)>,
        /// A tag that the lists of tags leave out, after this many reads of them, for this many
        /// reads.
        pub(super) tag_flap: Option<(String, u32, u32)>,
        pub(super) broken: bool,
        /// The type of the owner of the repository: `User` where none.
        pub(super) owner_type: Option<&'static str>,
        /// The repository that the image package is linked to: this one where none, and none
        /// at all where `package_unlinked`.
        pub(super) package_repository: Option<&'static str>,
        pub(super) package_unlinked: bool,
        /// Each version of the image package, as the projection of pruning gives it.
        pub(super) image_versions: Vec<Value>,
        /// Tags that read by name as annotated tags, with the SHA of their tag object.
        pub(super) annotated: Vec<(String, &'static str)>,
        /// How many reads by tag still give a release after its deletion.
        pub(super) by_tag_lag: u32,
        /// The tag and ID of the release deleted last, and the reads by tag that still give it.
        pub(super) ghost: Option<(String, u64, u32)>,
    }

    /// Lists of releases and of assets with the ID of their release, and how many reads of the
    /// releases they last.
    pub(super) type Stale = (u32, Vec<Value>, Vec<(u64, Value)>);

    /// What goes wrong with a write.
    #[derive(Debug, Clone)]
    pub(super) enum Fault {
        /// GitHub never takes it, and answers a 502.
        Refuse,
        /// GitHub never takes it, and answers a 422 with these words on stderr.
        RefuseWith(&'static str),
        /// GitHub takes it, and the answer is lost at the deadline.
        Lose,
        /// An upload that stops in the middle: an asset in the state `starter`, and a 502.
        LoseStarter,
        /// GitHub takes it, and the job dies there: no code of the run follows.
        Die,
        /// The write lands these other bytes, as the image or as the asset it uploads, and
        /// answers a failure.
        Other(&'static [u8]),
        /// GitHub takes it, and the runner fails after the program ran: a pipe that broke.
        BrokenPipe,
        /// GitHub refuses it for a rate limit that asks for this many seconds.
        Limited(u64),
    }

    pub(super) fn ended(code: i32, stdout: &[u8], stderr: &str) -> Attempt {
        Attempt::Ended {
            code: Some(code),
            stdout: stdout.to_vec(),
            stderr: stderr.to_owned(),
        }
    }

    /// The pages of `values`, 100 to a page, as `gh api --include --paginate --jq` prints them.
    fn pages(values: &[Value]) -> Vec<u8> {
        let lines: Vec<String> = values.iter().map(Value::to_string).collect();
        if lines.is_empty() {
            return page("200 OK", &[DATE], "").into_bytes();
        }
        lines
            .chunks(100)
            .map(|chunk| page("200 OK", &[DATE], &chunk.join("\n")))
            .collect::<String>()
            .into_bytes()
    }

    pub(super) fn failed(status: &str, headers: &[&str]) -> Attempt {
        let stdout = page(status, headers, "{\"message\":\"no\"}");
        ended(
            1,
            stdout.as_bytes(),
            &format!("gh: no (HTTP {})\n", &status[..3]),
        )
    }

    /// The measured error of skopeo 1.13.3 for a missing tag, for `reference`.
    fn missing_line(reference: &str, version: &str, image: &str) -> String {
        format!(
            "time=\"2026-11-18T13:15:51Z\" level=fatal msg=\"Error parsing image name \\\"{reference}\\\": reading manifest {version} in {image}: manifest unknown\"\n"
        )
    }

    impl Hub {
        fn answer(
            &mut self,
            program: Program,
            args: &[String],
            deadline: Duration,
            clock: &Cell<Duration>,
        ) -> Attempt {
            self.calls.push((program, args.to_vec(), deadline));
            self.starts.push(clock.get());
            clock.set(clock.get() + self.cost);
            let words = args.join(" ");
            let at = self.script.iter().position(|(key, _)| words.contains(key));
            if let Some(attempt) = at
                .and_then(|at| self.script.remove(at))
                .map(|(_, attempt)| attempt)
            {
                if let Attempt::TimedOut { .. } = attempt {
                    clock.set(clock.get() + deadline);
                }
                return attempt;
            }
            let write = (program == Program::Gh
                && args.iter().any(|arg| arg == "-X")
                && !words.contains("generate-notes"))
                || (program == Program::Skopeo && args.first().is_some_and(|arg| arg == "copy"));
            if write {
                clock.set(clock.get() + self.write_cost);
                self.broken = self.break_reads_after_write;
                let at = self.faults.iter().position(|(key, _)| words.contains(key));
                let fault = at
                    .and_then(|at| self.faults.remove(at))
                    .map(|(_, fault)| fault);
                return match fault {
                    None => self.write(program, args),
                    Some(Fault::Refuse) => failed("502 Bad Gateway", &[DATE]),
                    Some(Fault::RefuseWith(words)) => {
                        let stdout = page("422 Unprocessable Entity", &[DATE], "{}");
                        ended(1, stdout.as_bytes(), &format!("gh: {words} (HTTP 422)\n"))
                    }
                    Some(Fault::Lose) => {
                        self.write(program, args);
                        clock.set(clock.get() + deadline);
                        Attempt::TimedOut { after: deadline }
                    }
                    Some(Fault::LoseStarter) => {
                        self.write(program, args);
                        if let Some((_, asset)) = self.assets.last_mut() {
                            asset["state"] = json!("starter");
                            asset["digest"] = Value::Null;
                        }
                        failed("502 Bad Gateway", &[DATE])
                    }
                    Some(Fault::Other(bytes)) if program == Program::Gh => {
                        self.write(program, args);
                        let digest = format!("sha256:{:x}", Sha256::digest(bytes));
                        if let Some((_, asset)) = self.assets.last_mut() {
                            asset["digest"] = json!(digest);
                        }
                        failed("502 Bad Gateway", &[DATE])
                    }
                    Some(Fault::Other(bytes)) => {
                        self.image = Some(bytes.to_vec());
                        ended(
                            1,
                            b"",
                            "time=\"2026-11-18T13:15:52Z\" level=fatal msg=\"writing manifest: unknown\"\n",
                        )
                    }
                    Some(Fault::BrokenPipe) => {
                        let attempt = self.write(program, args);
                        self.runner_error = true;
                        attempt
                    }
                    Some(Fault::Limited(seconds)) => {
                        let header = format!("Retry-After: {seconds}");
                        failed("403 Forbidden", &[DATE, &header])
                    }
                    Some(Fault::Die) => {
                        self.write(program, args);
                        panic!("the job dies after {words}");
                    }
                };
            }
            match program {
                Program::Gh if self.broken => failed("401 Unauthorized", &[DATE]),
                Program::Gh => self.gh(args),
                Program::Skopeo => self.skopeo(args),
            }
        }

        /// Applies a write, and answers that it is done.
        fn write(&mut self, program: Program, args: &[String]) -> Attempt {
            if program == Program::Skopeo {
                let archive = args[3].strip_prefix("oci-archive:").expect("an archive");
                self.image = Some(std::fs::read(archive).expect("the archive"));
                self.hidden_image = self.image_lag;
                return ended(0, b"Writing manifest to image destination\n", "");
            }
            let at = |flag: &str| {
                let index = args.iter().position(|arg| arg == flag);
                index.map(|index| args[index + 1].clone())
            };
            let method = at("-X").expect("a method");
            let input = at("--input").map(|path| std::fs::read(path).expect("the input"));
            let url = args.iter().find(|arg| {
                ["repos/", "https://", "users/", "orgs/"]
                    .iter()
                    .any(|start| arg.starts_with(start))
            });
            let url = url.expect("an endpoint").clone();
            if method == "DELETE" && !url.starts_with("repos/") {
                let id = url.rsplit('/').next().and_then(|id| id.parse::<u64>().ok());
                let path = format!("{}/versions/", self.package_path());
                assert!(url.starts_with(&path), "{url}");
                let before = self.image_versions.len();
                self.image_versions
                    .retain(|found| Some(found["id"].as_u64()) != Some(id));
                if self.image_versions.len() == before {
                    return failed("404 Not Found", &[DATE]);
                }
                return ended(0, page("204 No Content", &[DATE], "").as_bytes(), "");
            }
            let path = url
                .strip_prefix(&format!("repos/{REPO}/"))
                .map(str::to_owned)
                .or_else(|| {
                    let prefix = format!("https://uploads.github.com/repos/{REPO}/");
                    url.strip_prefix(&prefix).map(str::to_owned)
                })
                .expect("this repository");
            let id_of = |text: &str| text.parse::<u64>().expect("an id");
            self.next_id += 1;
            let new_id = 1000 + self.next_id;
            match method.as_str() {
                "POST" if path == "releases" => {
                    let body: Value =
                        serde_json::from_slice(&input.expect("a body")).expect("json");
                    let target = self
                        .create_target
                        .clone()
                        .map_or(body["target_commitish"].clone(), Value::from);
                    self.releases.push(json!({ "id": new_id, "tag_name": body["tag_name"],
                        "draft": true, "prerelease": body["prerelease"], "target_commitish": target }));
                    self.hidden_release = Some((new_id, self.list_lag));
                    ended(
                        0,
                        page("201 Created", &[DATE], &format!("{{\"id\":{new_id}}}")).as_bytes(),
                        "",
                    )
                }
                "POST" => {
                    let (release, name) = path
                        .strip_prefix("releases/")
                        .and_then(|rest| rest.split_once("/assets?name="))
                        .expect("an upload");
                    let bytes = input.expect("a body");
                    let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
                    self.assets.push((
                        id_of(release),
                        json!({ "id": new_id, "name": name,
                        "state": "uploaded", "digest": digest }),
                    ));
                    ended(
                        0,
                        page("201 Created", &[DATE], &format!("{{\"name\":\"{name}\"}}"))
                            .as_bytes(),
                        "",
                    )
                }
                "DELETE" if path.starts_with("git/refs/tags/") => {
                    let name = &path["git/refs/tags/".len()..];
                    let before = self.tags.len();
                    self.tags.retain(|tag| tag["name"] != name);
                    if self.tags.len() == before {
                        return failed("404 Not Found", &[DATE]);
                    }
                    ended(0, page("204 No Content", &[DATE], "").as_bytes(), "")
                }
                "DELETE" if !path.starts_with("releases/assets/") => {
                    let id = id_of(path.strip_prefix("releases/").expect("a release"));
                    let before = self.releases.len();
                    if let Some(found) = self.releases.iter().find(|found| found["id"] == id) {
                        let tag = found["tag_name"].as_str().expect("a tag").to_owned();
                        self.ghost = Some((tag, id, self.by_tag_lag));
                    }
                    self.releases.retain(|found| found["id"] != id);
                    if self.releases.len() == before {
                        return failed("404 Not Found", &[DATE]);
                    }
                    ended(0, page("204 No Content", &[DATE], "").as_bytes(), "")
                }
                "DELETE" => {
                    let asset = id_of(path.strip_prefix("releases/assets/").expect("an asset"));
                    let before = self.assets.len();
                    self.assets.retain(|(_, found)| found["id"] != asset);
                    if self.assets.len() == before {
                        return failed("404 Not Found", &[DATE]);
                    }
                    ended(0, page("204 No Content", &[DATE], "").as_bytes(), "")
                }
                "PATCH" => {
                    let id = id_of(path.strip_prefix("releases/").expect("a release"));
                    let body: Value =
                        serde_json::from_slice(&input.expect("a body")).expect("json");
                    let release = self
                        .releases
                        .iter_mut()
                        .find(|found| found["id"] == id)
                        .expect("the release");
                    release["draft"] = body["draft"].clone();
                    release["prerelease"] = body["prerelease"].clone();
                    let name = release["tag_name"].as_str().expect("a tag").to_owned();
                    let target = release["target_commitish"].clone();
                    if !self.tags.iter().any(|tag| tag["name"] == name.as_str()) {
                        self.tags
                            .push(json!({ "name": name, "commit": { "sha": target } }));
                        self.hidden_tag = Some((name, self.tag_lag));
                    }
                    ended(
                        0,
                        page("200 OK", &[DATE], &format!("{{\"id\":{id}}}")).as_bytes(),
                        "",
                    )
                }
                other => panic!("a method the fake does not know: {other}"),
            }
        }

        fn gh(&mut self, args: &[String]) -> Attempt {
            assert_eq!(args[..2], ["api", "--include"], "{args:?}");
            let endpoint = args
                .iter()
                .find(|arg| {
                    ["repos/", "users/", "orgs/"]
                        .iter()
                        .any(|start| arg.starts_with(start))
                })
                .expect("an endpoint");
            if !endpoint.starts_with("repos/") {
                return self.package_read(endpoint);
            }
            if *endpoint == format!("repos/{REPO}") {
                let kind = self.owner_type.unwrap_or("User");
                return ended(
                    0,
                    &pages(&[json!({ "login": "bitcldr", "type": kind })]),
                    "",
                );
            }
            let path = endpoint
                .strip_prefix(&format!("repos/{REPO}/"))
                .expect("this repository");
            let id_of = |text: &str| text.parse::<u64>().ok();
            if let Some(name) = path.strip_prefix("git/ref/tags/") {
                let Some(tag) = self.tags.iter().find(|tag| tag["name"] == name) else {
                    return failed("404 Not Found", &[DATE]);
                };
                let annotated = self.annotated.iter().find(|(tag, _)| tag == name);
                let object = match annotated {
                    Some((_, sha)) => json!({ "sha": sha, "type": "tag" }),
                    None => json!({ "sha": tag["commit"]["sha"], "type": "commit" }),
                };
                let found = json!({ "ref": format!("refs/tags/{name}"), "object": object });
                return ended(0, &pages(&[found]), "");
            }
            if let Some(tag) = path.strip_prefix("releases/tags/") {
                if let Some((_, id, reads)) = self
                    .ghost
                    .as_mut()
                    .filter(|(name, _, reads)| name == tag && *reads > 0)
                {
                    *reads -= 1;
                    let id = *id;
                    return ended(0, &pages(&[json!({ "id": id })]), "");
                }
                let found = self
                    .releases
                    .iter()
                    .find(|release| release["tag_name"] == tag && release["draft"] == false);
                return match found {
                    Some(release) => ended(0, &pages(&[json!({ "id": release["id"] })]), ""),
                    None => failed("404 Not Found", &[DATE]),
                };
            }
            if path == "releases/generate-notes" {
                return ended(0, &pages(&[json!({ "body": "## What changed\n" })]), "");
            }
            let stale = self.stale.as_ref().filter(|(reads, _, _)| *reads > 0);
            let values: Vec<Value> = if path == "releases?per_page=100" {
                if let Some((reads, releases, _)) =
                    self.stale.as_mut().filter(|(reads, _, _)| *reads > 0)
                {
                    *reads -= 1;
                    let releases = releases.clone();
                    return ended(0, &pages(&releases), "");
                }
                let mut releases = self.releases.clone();
                if let Some((id, reads)) =
                    self.hidden_release.as_mut().filter(|(_, reads)| *reads > 0)
                {
                    *reads -= 1;
                    let id = *id;
                    releases.retain(|release| release["id"] != id);
                }
                releases
            } else if path == "tags?per_page=100" {
                if let Some((reads, tags)) = self.tags_after.as_mut() {
                    if *reads == 0 {
                        self.tags = tags.clone();
                        self.tags_after = None;
                    } else {
                        *reads -= 1;
                    }
                }
                let mut tags = self.tags.clone();
                if let Some((name, skip, hide)) = self.tag_flap.as_mut() {
                    if *skip > 0 {
                        *skip -= 1;
                    } else if *hide > 0 {
                        *hide -= 1;
                        let name = name.clone();
                        tags.retain(|tag| tag["name"] != name.as_str());
                    }
                }
                if let Some((name, reads)) =
                    self.hidden_tag.as_mut().filter(|(_, reads)| *reads > 0)
                {
                    *reads -= 1;
                    let name = name.clone();
                    tags.retain(|tag| tag["name"] != name.as_str());
                }
                tags
            } else if let Some(id) = path
                .strip_prefix("releases/")
                .and_then(|rest| rest.strip_suffix("/assets?per_page=100"))
            {
                let id = id_of(id).expect("an id");
                let assets = match stale {
                    Some((_, _, assets)) => assets.clone(),
                    None => self.assets.clone(),
                };
                let mut listed: Vec<Value> = assets
                    .into_iter()
                    .filter(|(release, _)| *release == id)
                    .map(|(_, asset)| asset)
                    .collect();
                if let Some((name, skip, hide)) = self.flap.as_mut() {
                    if *skip > 0 {
                        *skip -= 1;
                    } else if *hide > 0 {
                        *hide -= 1;
                        listed.retain(|asset| asset["name"] != name.as_str());
                    }
                }
                listed
            } else if let Some(id) = path.strip_prefix("releases/").and_then(id_of) {
                let found = self.releases.iter().find(|release| release["id"] == id);
                let Some(release) = found else {
                    return failed("404 Not Found", &[DATE]);
                };
                let mut release = release.clone();
                release["upload_url"] = json!(format!(
                    "https://uploads.github.com/repos/{REPO}/releases/{id}/assets{{?name,label}}"
                ));
                let assets: Vec<Value> = self
                    .assets
                    .iter()
                    .filter(|(owner, _)| *owner == id)
                    .map(|(_, asset)| asset.clone())
                    .collect();
                release["assets"] = Value::Array(assets);
                vec![release]
            } else if let Some(range) = path
                .strip_prefix("compare/")
                .and_then(|rest| rest.strip_suffix("?per_page=1"))
            {
                let found = self.relations.iter().find(|(known, _)| known == range);
                let (_, status) = found.expect("a known comparison");
                vec![json!({ "status": status })]
            } else {
                panic!("an endpoint the fake does not know: {endpoint}");
            };
            ended(0, &pages(&values), "")
        }

        /// The path of the image package, under the kind of its owner.
        fn package_path(&self) -> String {
            let kind = match self.owner_type.unwrap_or("User") {
                "Organization" => "orgs",
                _ => "users",
            };
            format!("{kind}/bitcldr/packages/container/tadoru")
        }

        /// A read of the image package, of the list of its versions, or of one version. A path
        /// of the other kind of owner is not found, as on GitHub.
        fn package_read(&mut self, endpoint: &str) -> Attempt {
            let package = self.package_path();
            let Some(rest) = endpoint.strip_prefix(package.as_str()) else {
                return failed("404 Not Found", &[DATE]);
            };
            if rest.is_empty() {
                let linked = match (self.package_unlinked, self.package_repository) {
                    (true, _) => Value::Null,
                    (false, linked) => json!(linked.unwrap_or(REPO)),
                };
                return ended(0, &pages(&[json!({ "repository": linked })]), "");
            }
            if rest == "/versions?per_page=100&state=active" {
                return ended(0, &pages(&self.image_versions), "");
            }
            let id = rest
                .strip_prefix("/versions/")
                .and_then(|id| id.parse::<u64>().ok());
            let found = self
                .image_versions
                .iter()
                .find(|version| version["id"].as_u64() == id);
            match found {
                Some(version) => ended(0, &pages(std::slice::from_ref(version)), ""),
                None => failed("404 Not Found", &[DATE]),
            }
        }

        fn skopeo(&mut self, args: &[String]) -> Attempt {
            if args == ["--version"] {
                return ended(0, registry::SKOPEO_VERSION.as_bytes(), "");
            }
            let version = args[2].rsplit(':').next().expect("a version").to_owned();
            let reference = format!("docker://{IMAGE}:{version}");
            assert_eq!(args, ["inspect", "--raw", reference.as_str()]);
            let missing = || ended(1, b"", &missing_line(&reference, &version, IMAGE));
            if self.hidden_image > 0 {
                self.hidden_image -= 1;
                return missing();
            }
            match &self.image {
                Some(bytes) => ended(0, bytes, ""),
                None => missing(),
            }
        }
    }

    /// Runs `read` against `hub` with a clock of its own, and gives what it read, the hub, and
    /// the time that passed.
    pub(super) fn with<T>(
        hub: Hub,
        read: impl FnOnce(&mut Reader<'_, '_>) -> T,
    ) -> (T, Hub, Duration) {
        let (found, hub, elapsed) = run_in(hub, &plan(), read);
        (found.expect("no fault of Die"), hub, elapsed)
    }

    /// As `with`, for `plan`. Where a fault `Die` stops the job, it gives no value, and the hub
    /// holds what the job wrote.
    pub(super) fn run_in<T>(
        hub: Hub,
        plan: &Plan,
        read: impl FnOnce(&mut Reader<'_, '_>) -> T,
    ) -> (Option<T>, Hub, Duration) {
        let base = Instant::now();
        let start = hub.clock;
        let clock = Cell::new(start);
        let hub = RefCell::new(hub);
        let now = || base + clock.get();
        let sleep = |pause: Duration| clock.set(clock.get() + pause);
        let wall = || WALL;
        let mut run = |program: Program, args: &[String], deadline: Duration, _: Limits| {
            let attempt = hub.borrow_mut().answer(program, args, deadline, &clock);
            if std::mem::take(&mut hub.borrow_mut().runner_error) {
                return Err(Error::Output {
                    program: "gh".to_owned(),
                    detail: "cannot read its stdout: Broken pipe".to_owned(),
                });
            }
            Ok(attempt)
        };
        let mut outside = Outside {
            run: &mut run,
            now: &now,
            wall: &wall,
            sleep: &sleep,
        };
        let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            read(&mut Reader::new(&mut outside, plan, REPO, BUDGET))
        }));
        let mut hub = hub.into_inner();
        hub.clock = clock.get();
        (found.ok(), hub, clock.get() - start)
    }

    pub(super) fn release(id: u64, tag: &str, draft: bool) -> Value {
        json!({ "id": id, "tag_name": tag, "draft": draft, "prerelease": true,
            "target_commitish": SHA })
    }

    fn asset(id: u64, name: &str) -> Value {
        json!({ "id": id, "name": name, "state": "uploaded",
            "digest": format!("sha256:{}", "a".repeat(64)) })
    }

    pub(super) fn tag(name: &str, sha: &str) -> Value {
        json!({ "name": name, "commit": { "sha": sha } })
    }

    /// A hub with the draft of the plan (ID 5) and one asset, an older release (ID 4) with an
    /// asset of its own, two tags, and the image.
    fn drafted() -> Hub {
        Hub {
            releases: vec![
                release(4, "v0.1.0-dev.41", false),
                release(5, &format!("v{VERSION}"), true),
            ],
            assets: vec![(4, asset(40, "old")), (5, asset(50, "SHA256SUMS"))],
            tags: vec![tag("v0.1.0-dev.41", BASE)],
            image: Some(b"{}".to_vec()),
            ..Hub::default()
        }
    }

    fn accept(_: &Observation) -> Outcome {
        Outcome::Accept
    }

    pub(super) fn words(hub: &Hub) -> Vec<String> {
        hub.calls
            .iter()
            .map(|(_, args, _)| args.join(" "))
            .collect()
    }

    #[test]
    fn an_observation_reads_the_releases_the_own_assets_the_tags_and_the_image() {
        let (found, hub, _) = with(drafted(), |reader| reader.observe(BUDGET.first, accept));
        let found = found.expect("observed");
        let own = found.own(&plan()).expect("one release").expect("the draft");
        assert_eq!(
            (own.release.id.to_string(), own.assets.len()),
            ("5".to_owned(), 1)
        );
        let ids: Vec<String> = found.releases.iter().map(|r| r.id.to_string()).collect();
        assert_eq!(ids, ["4", "5"]);
        let assets: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(assets, ["SHA256SUMS"]);
        assert_eq!(found.tags[0].commit.sha.as_str(), BASE);
        let digest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
        assert_eq!(
            found.image,
            ImageTag::At(Digest::try_from(digest.to_owned()).expect("digest"))
        );
        assert_eq!(
            words(&hub),
            [
                "api --include --paginate repos/bitcldr/tadoru/releases?per_page=100 --jq .[] | {id, tag_name, draft, prerelease, target_commitish}",
                "api --include --paginate repos/bitcldr/tadoru/releases/5/assets?per_page=100 --jq .[] | {id, name, state, digest}",
                "api --include --paginate repos/bitcldr/tadoru/tags?per_page=100 --jq .[] | {name, commit: {sha: .commit.sha}}",
                "--version",
                "inspect --raw docker://ghcr.io/bitcldr/tadoru:0.1.0-dev.42",
            ]
        );
        // The control: with no release of the plan, no assets are read, and the image is missing.
        let hub = Hub {
            releases: vec![release(4, "v0.1.0-dev.41", false)],
            ..drafted()
        };
        let hub = Hub { image: None, ..hub };
        let (found, hub, _) = with(hub, |reader| reader.observe(BUDGET.first, accept));
        let found = found.expect("observed");
        assert!(found.assets.is_empty());
        assert_eq!(found.image, ImageTag::Missing);
        assert!(!words(&hub).iter().any(|call| call.contains("/assets")));
        // More than 100 releases come on several pages, and all count.
        let many: Vec<Value> = (100..350)
            .map(|id| release(id, &format!("v0.0.{id}"), false))
            .collect();
        let hub = Hub {
            releases: many,
            ..drafted()
        };
        let (found, _, _) = with(hub, |reader| reader.observe(BUDGET.first, accept));
        assert_eq!(found.expect("observed").releases.len(), 250);
    }

    #[test]
    fn a_read_that_fails_is_read_again_and_never_counts_as_missing() {
        let bad_gateway = || failed("502 Bad Gateway", &[DATE]);
        // A page of the list, then a failure of the next: nothing of it is used.
        let partial = || {
            let mut stdout = pages(&[release(4, "v0.1.0-dev.41", false)]);
            stdout.extend(page("502 Bad Gateway", &[DATE], "{}").into_bytes());
            ended(1, &stdout, "gh: Server Error (HTTP 502)\n")
        };
        let network = || {
            let reference = format!("docker://{IMAGE}:{VERSION}");
            let line = format!(
                "time=\"2026-11-18T12:57:02Z\" level=fatal msg=\"Error parsing image name \\\"{reference}\\\": pinging container registry ghcr.io: dial tcp: lookup ghcr.io: no such host\"\n"
            );
            ended(1, b"", &line)
        };
        let hub = Hub {
            script: VecDeque::from([
                ("releases?", bad_gateway()),
                ("releases?", partial()),
                ("inspect", network()),
                (
                    "inspect",
                    Attempt::TimedOut {
                        after: BUDGET.command,
                    },
                ),
            ]),
            image: None,
            ..drafted()
        };
        let (found, hub, _) = with(hub, |reader| reader.observe(BUDGET.first, accept));
        let found = found.expect("observed in the end");
        assert_eq!(
            found.releases.len(),
            2,
            "the whole list, not the partial one"
        );
        assert_eq!(found.image, ImageTag::Missing);
        let releases = words(&hub)
            .iter()
            .filter(|call| call.contains("releases?"))
            .count();
        assert_eq!(
            releases, 5,
            "two failed rounds, two that failed at the image, the last"
        );
        // Past the budget: the last failure stops the run, and no write could follow.
        let hub = Hub {
            script: (0..100).map(|_| ("releases?", bad_gateway())).collect(),
            ..drafted()
        };
        let (found, hub, elapsed) = with(hub, |reader| reader.observe(BUDGET.first, accept));
        assert!(
            matches!(&found, Err(Error::ReadFailed { what, answer }) if what == "the releases" && answer.contains("HTTP 502")),
            "{found:?}"
        );
        assert!(elapsed <= BUDGET.first, "{elapsed:?}");
        assert!(hub.calls.len() > 5, "read again: {}", hub.calls.len());
        // A registry that keeps failing stays C7, and never becomes missing.
        let hub = Hub {
            script: (0..100).map(|_| ("inspect", network())).collect(),
            ..drafted()
        };
        let (found, _, _) = with(hub, |reader| reader.observe(BUDGET.first, accept));
        assert!(
            matches!(found, Err(Error::RegistryRead { .. })),
            "{found:?}"
        );
    }

    #[test]
    fn a_refusal_a_limit_failure_or_a_broken_answer_stops_at_once() {
        let too_long = Attempt::TooLong {
            stream: crate::run::Stream::Stdout,
            limit: 1,
        };
        let cases: Vec<(&str, &'static str, Attempt)> = vec![
            (
                "403",
                "releases?",
                failed("403 Forbidden", &[DATE, "X-Ratelimit-Remaining: 900"]),
            ),
            ("404", "tags?", failed("404 Not Found", &[DATE])),
            ("too long", "assets?", too_long.clone()),
            (
                "not JSON",
                "tags?",
                ended(0, page("200 OK", &[DATE], "{\"name\"").as_bytes(), ""),
            ),
            (
                "another skopeo",
                "--version",
                ended(0, b"skopeo version 1.25.1\n", ""),
            ),
            ("skopeo too long", "inspect", too_long),
            (
                "gh not logged in",
                "releases?",
                ended(4, b"", "gh auth login\n"),
            ),
            (
                "a filter that fails",
                "tags?",
                ended(
                    1,
                    page("200 OK", &[DATE], "").as_bytes(),
                    "cannot iterate over: null\n",
                ),
            ),
            (
                "skopeo 403 at the token",
                "inspect",
                registry_refusal(
                    "Requesting bearer token: invalid status code from registry 403 (Forbidden)",
                ),
            ),
            (
                "skopeo 401",
                "inspect",
                registry_refusal(
                    "Requesting bearer token: invalid status code from registry 401 (Unauthorized)",
                ),
            ),
            (
                "skopeo denied",
                "inspect",
                registry_refusal(
                    "reading manifest 0.1.0-dev.42 in ghcr.io/bitcldr/tadoru: denied: permission_denied",
                ),
            ),
            (
                "skopeo 403 at the manifest",
                "inspect",
                registry_refusal(
                    "reading manifest 0.1.0-dev.42 in ghcr.io/bitcldr/tadoru: error parsing HTTP 403 response body: invalid character '<' looking for beginning of value",
                ),
            ),
            (
                "gh output out of form",
                "tags?",
                ended(1, b"garbage\n", "gh: something\n"),
            ),
        ];
        for (case, key, attempt) in cases {
            let hub = Hub {
                script: VecDeque::from([(key, attempt)]),
                ..drafted()
            };
            let (found, hub, _) = with(hub, |reader| reader.observe(BUDGET.first, accept));
            assert!(found.is_err(), "{case}");
            let tries = words(&hub).iter().filter(|call| call.contains(key)).count();
            assert_eq!(tries, 1, "{case}: {found:?}");
        }
        // Two releases of the planned tag are a refusal of the decision, not a failed read.
        let mut hub = drafted();
        hub.releases.push(release(6, &format!("v{VERSION}"), true));
        let (found, hub, _) = with(hub, |reader| reader.observe(BUDGET.first, accept));
        assert!(
            matches!(found, Err(Error::ReleaseTwice { .. })),
            "{found:?}"
        );
        assert_eq!(hub.calls.len(), 1);
    }

    #[test]
    fn a_rate_limit_waits_as_github_asks_and_stops_where_the_wait_passes_the_phase() {
        let hub = Hub {
            script: VecDeque::from([(
                "tags?",
                failed("429 Too Many Requests", &[DATE, "Retry-After: 100"]),
            )]),
            ..drafted()
        };
        let (found, hub, elapsed) = with(hub, |reader| reader.observe(BUDGET.first, accept));
        assert!(found.is_ok(), "{found:?}");
        assert!(elapsed >= Duration::from_secs(100), "{elapsed:?}");
        assert_eq!(
            words(&hub)
                .iter()
                .filter(|call| call.contains("tags?"))
                .count(),
            2
        );
        // A wait past the end of the phase stops with no other request.
        let hub = Hub {
            script: VecDeque::from([(
                "tags?",
                failed("403 Forbidden", &[DATE, "Retry-After: 400"]),
            )]),
            ..drafted()
        };
        let (found, hub, elapsed) = with(hub, |reader| reader.observe(BUDGET.first, accept));
        assert!(
            matches!(found, Err(Error::RateLimited { wait: 400, .. })),
            "{found:?}"
        );
        assert_eq!(
            hub.calls.len(),
            3,
            "releases, assets, tags: {:?}",
            words(&hub)
        );
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
        // The same for a read later in the run: the wait from before stops it at once.
        let hub = Hub {
            script: VecDeque::from([(
                "tags?",
                failed("429 Too Many Requests", &[DATE, "Retry-After: 250"]),
            )]),
            relations: vec![(format!("{BASE}...{SHA}"), "ahead")],
            ..drafted()
        };
        let (found, hub, _) = with(hub, |reader| {
            let first = reader.observe(BUDGET.settle, accept).map(drop);
            (
                first,
                reader.relation(&sha(BASE), &sha(SHA)).map(|a| a.relation),
            )
        });
        assert!(
            matches!(found.0, Err(Error::RateLimited { .. })),
            "{found:?}"
        );
        assert_eq!(found.1.ok(), Some(Relation::Descendant));
        assert_eq!(
            words(&hub)
                .iter()
                .filter(|call| call.contains("compare"))
                .count(),
            1
        );
    }

    /// An error line of skopeo 1.13.3 for the reference of the plan, with `cause` after it.
    fn registry_refusal(cause: &str) -> Attempt {
        let line = format!(
            "time=\"2026-11-18T13:15:52Z\" level=fatal msg=\"Error parsing image name \\\"docker://{IMAGE}:{VERSION}\\\": {cause}\"\n"
        );
        ended(1, b"", &line)
    }

    #[test]
    fn each_refusal_names_its_cause() {
        let cases: Vec<(&'static str, Attempt)> = vec![
            ("releases?", ended(4, b"", "gh auth login\n")),
            ("tags?", failed("404 Not Found", &[DATE])),
            ("tags?", failed("403 Forbidden", &[DATE])),
            (
                "tags?",
                ended(0, page("200 OK", &[DATE], "{\"name\"").as_bytes(), ""),
            ),
        ];
        let mut found = Vec::new();
        for (key, attempt) in cases {
            let hub = Hub {
                script: VecDeque::from([(key, attempt)]),
                ..drafted()
            };
            let (read, _, _) = with(hub, |reader| reader.observe(BUDGET.first, accept));
            found.push(read.map(drop));
        }
        assert!(
            matches!(&found[0], Err(Error::GhUnusable { what, .. }) if what == "the releases"),
            "{found:?}"
        );
        assert!(
            matches!(&found[1], Err(Error::GithubNotFound { what, .. }) if what == "the tags"),
            "{found:?}"
        );
        assert!(
            matches!(&found[2], Err(Error::GithubRefused { .. })),
            "{found:?}"
        );
        assert!(
            matches!(&found[3], Err(Error::GhJson { endpoint, .. }) if endpoint == "repos/bitcldr/tadoru/tags?per_page=100"),
            "{found:?}"
        );
        // The guard read of a release that is gone says so.
        let (gone, _, _) = with(drafted(), |reader| reader.release(id(9)));
        assert!(
            matches!(gone, Err(Error::GithubNotFound { .. })),
            "{gone:?}"
        );
    }

    #[test]
    fn a_kept_wait_holds_for_the_next_request_of_another_phase() {
        let limit = |seconds: &str| {
            let header = format!("Retry-After: {seconds}");
            failed("429 Too Many Requests", &[DATE, &header])
        };
        // The settle phase has 120 s: a wait of 200 s stops it with no other request, and the
        // comparison that follows, in a phase of 300 s, starts after the wait.
        let hub = Hub {
            script: VecDeque::from([("tags?", limit("200"))]),
            relations: vec![(format!("{BASE}...{SHA}"), "ahead")],
            ..drafted()
        };
        let (found, hub, _) = with(hub, |reader| {
            let first = reader.observe(BUDGET.settle, accept).map(drop);
            (
                first,
                reader.relation(&sha(BASE), &sha(SHA)).map(|a| a.relation),
            )
        });
        assert!(
            matches!(found.0, Err(Error::RateLimited { wait: 200, .. })),
            "{found:?}"
        );
        assert_eq!(found.1.ok(), Some(Relation::Descendant));
        let limited_at = hub.starts[2];
        let compared_at = hub.starts[3];
        assert!(
            compared_at >= limited_at + Duration::from_secs(200),
            "{:?}",
            hub.starts
        );
        // The control: with no wait, the comparison starts at once.
        let hub = Hub {
            relations: vec![(format!("{BASE}...{SHA}"), "ahead")],
            ..drafted()
        };
        let (_, hub, _) = with(hub, |reader| reader.relation(&sha(BASE), &sha(SHA)));
        assert_eq!(hub.starts, [Duration::ZERO]);
        // A kept wait longer than the next phase stops it with no request, and no time passes.
        let hub = Hub {
            script: VecDeque::from([("tags?", limit("200"))]),
            ..drafted()
        };
        let (found, hub, _) = with(hub, |reader| {
            let first = reader.observe(BUDGET.settle, accept).map(drop);
            let second = reader.observe(Duration::from_secs(100), accept).map(drop);
            (first, (), second)
        });
        assert!(
            matches!(found.0, Err(Error::RateLimited { .. })),
            "{found:?}"
        );
        assert!(
            matches!(found.2, Err(Error::RateLimited { .. })),
            "{found:?}"
        );
        assert_eq!(
            hub.calls.len(),
            3,
            "no request in the second phase: {:?}",
            words(&hub)
        );
        // A wait that no clock can hold stops the run, now and in the next phase, without a panic.
        let hub = Hub {
            script: VecDeque::from([("tags?", limit("18446744073709551615"))]),
            ..drafted()
        };
        let (found, hub, elapsed) = with(hub, |reader| {
            let first = reader.observe(BUDGET.first, accept).map(drop);
            (first, reader.observe(BUDGET.first, accept).map(drop))
        });
        assert!(
            matches!(found.0, Err(Error::RateLimited { wait: u64::MAX, .. })),
            "{found:?}"
        );
        assert!(
            matches!(found.1, Err(Error::RateLimited { .. })),
            "{found:?}"
        );
        assert_eq!(hub.calls.len(), 3);
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    }

    pub(super) fn id(value: u64) -> ReleaseId {
        serde_json::from_value(json!(value)).expect("id")
    }

    pub(super) fn sha(value: &str) -> Sha {
        Sha::read("sha", value).expect("sha")
    }

    #[test]
    fn each_command_gets_the_time_left_of_its_phase() {
        let hub = Hub {
            cost: Duration::from_secs(50),
            ..drafted()
        };
        let (found, hub, elapsed) = with(hub, |reader| reader.observe(BUDGET.settle, accept));
        let deadlines: Vec<u64> = hub
            .calls
            .iter()
            .map(|(_, _, deadline)| deadline.as_secs())
            .collect();
        // 120 s: the commands start at 0, 50 and 100 s, and the phase ends at the fourth.
        assert_eq!(deadlines[..3], [60, 60, 20], "{deadlines:?}");
        assert!(found.is_err(), "{found:?}");
        assert!(
            elapsed <= BUDGET.settle + Duration::from_secs(50),
            "{elapsed:?}"
        );
        // A command that runs to its deadline ends the phase with the time it took.
        let hub = Hub {
            script: VecDeque::from([(
                "releases?",
                Attempt::TimedOut {
                    after: BUDGET.command,
                },
            )]),
            ..drafted()
        };
        let (found, hub, _) = with(hub, |reader| reader.observe(BUDGET.settle, accept));
        assert!(found.is_ok(), "{found:?}");
        assert_eq!(hub.calls[0].2, BUDGET.command);
        assert!(hub.calls[1].2 <= BUDGET.command);
    }

    #[test]
    fn a_judge_waits_or_refuses() {
        let seen = Cell::new(0);
        let third = |_: &Observation| {
            seen.set(seen.get() + 1);
            if seen.get() < 3 {
                Outcome::Wait("the image".to_owned())
            } else {
                Outcome::Accept
            }
        };
        let (found, _, _) = with(drafted(), |reader| reader.observe(BUDGET.settle, third));
        assert!(found.is_ok(), "{found:?}");
        assert_eq!(seen.get(), 3);
        let never = |_: &Observation| Outcome::Wait("the image".to_owned());
        let (found, _, elapsed) = with(drafted(), |reader| reader.observe(BUDGET.settle, never));
        assert!(
            matches!(&found, Err(Error::Unsettled { reason, seconds: 120 }) if reason == "the image"),
            "{found:?}"
        );
        assert!(elapsed <= BUDGET.settle, "{elapsed:?}");
        let refuse = |_: &Observation| {
            Outcome::Refuse(Error::TagGone {
                tag: "v1".to_owned(),
                sha: SHA.to_owned(),
            })
        };
        let (found, hub, _) = with(drafted(), |reader| reader.observe(BUDGET.settle, refuse));
        assert!(matches!(found, Err(Error::TagGone { .. })), "{found:?}");
        assert_eq!(hub.calls.len(), 5, "one round");
    }

    #[test]
    fn g8_reads_the_relation_of_the_planned_commit_to_the_base() {
        let hub = Hub {
            relations: vec![(format!("{BASE}...{SHA}"), "behind")],
            ..Hub::default()
        };
        let (found, hub, _) = with(hub, |reader| reader.relation(&sha(BASE), &sha(SHA)));
        let found = found.expect("relation");
        assert_eq!(
            (found.base, found.head, found.relation),
            (sha(BASE), sha(SHA), Relation::Ancestor)
        );
        assert_eq!(
            words(&hub),
            [format!(
                "api --include repos/bitcldr/tadoru/compare/{BASE}...{SHA}?per_page=1 --jq {{status}}"
            )]
        );
        let hub = Hub {
            relations: vec![(format!("{BASE}...{SHA}"), "unknown")],
            ..Hub::default()
        };
        let (found, hub, _) = with(hub, |reader| reader.relation(&sha(BASE), &sha(SHA)));
        assert!(matches!(found, Err(Error::GhJson { .. })), "{found:?}");
        assert_eq!(hub.calls.len(), 1);
    }

    #[test]
    fn a_release_is_read_again_by_its_id_with_its_assets() {
        let (found, hub, _) = with(drafted(), |reader| reader.release(id(5)));
        let found = found.expect("release");
        assert!(found.release.draft);
        let names: Vec<&str> = found
            .assets
            .iter()
            .map(|asset| asset.name.as_str())
            .collect();
        assert_eq!(names, ["SHA256SUMS"]);
        assert_eq!(
            found.upload_url,
            "https://uploads.github.com/repos/bitcldr/tadoru/releases/5/assets{?name,label}"
        );
        assert_eq!(
            words(&hub),
            [
                "api --include repos/bitcldr/tadoru/releases/5 --jq {id, tag_name, draft, prerelease, target_commitish} + {upload_url, assets: [.assets[] | {id, name, state, digest}]}"
            ]
        );
        let (found, _, _) = with(drafted(), |reader| reader.release(id(9)));
        assert!(
            matches!(found, Err(Error::GithubNotFound { .. })),
            "{found:?}"
        );
    }

    #[test]
    fn a_write_never_waits_past_the_time_of_a_read_after_a_write() {
        let asset: crate::publication::AssetId = serde_json::from_value(json!(40)).expect("id");
        let (found, hub, elapsed) = with(drafted(), |reader| {
            let now = (reader.outside.now)();
            reader.cooldown = Some(Cooldown::Until(
                now + BUDGET.settle + Duration::from_secs(1),
            ));
            reader.delete_asset(asset)
        });
        assert!(matches!(found, Err(Error::RateLimited { .. })), "{found:?}");
        assert!(hub.calls.is_empty());
        assert_eq!(elapsed, Duration::ZERO);
        // The control: a wait within it is slept out, and the write runs.
        let (found, hub, elapsed) = with(drafted(), |reader| {
            let now = (reader.outside.now)();
            reader.cooldown = Some(Cooldown::Until(now + BUDGET.settle));
            reader.delete_asset(asset)
        });
        assert!(found.is_ok(), "{found:?}");
        assert_eq!(hub.calls.len(), 1);
        assert_eq!(elapsed, BUDGET.settle);
    }

    #[test]
    fn the_pause_doubles_up_to_its_last_and_spreads() {
        let pauses: Vec<u128> = (1..=7)
            .map(|tries| pause(&BUDGET, tries).as_millis())
            .collect();
        // 2, 4, 8, 16, 30, 30, 30 s, each times 75 % to 125 %.
        for (found, doubled) in pauses
            .iter()
            .zip([2_000, 4_000, 8_000, 16_000, 30_000, 30_000, 30_000])
        {
            assert!(
                *found >= doubled * 75 / 100 && *found <= doubled * 125 / 100,
                "{pauses:?}"
            );
        }
    }

    /// A script at a path of a new directory, run by the real runner.
    fn script(body: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("program");
        let draft = dir.path().join("program.new");
        std::fs::write(&draft, format!("#!/bin/sh\n{body}")).expect("script");
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(&draft, mode).expect("mode");
        std::fs::rename(&draft, &path).expect("rename");
        (dir, path)
    }

    #[test]
    fn the_real_runner_passes_the_exact_arguments_and_the_locale_of_skopeo() {
        let body = page(
            "200 OK",
            &[DATE],
            "{\"name\":\"v1\",\"commit\":{\"sha\":\"x\"}}",
        );
        let (_dir, gh) = script(&format!(
            "[ \"$*\" = 'api --include --paginate repos/o/r/tags?per_page=100 --jq .[] | {{name}}' ] || {{ echo \"args: $*\" >&2; exit 9; }}\nprintf '%s' '{body}'\n"
        ));
        let (_dir, skopeo) =
            script("[ \"$LC_ALL\" = C ] || exit 9\nprintf 'skopeo version 1.13.3\\n'\n");
        let programs = Programs { gh, skopeo };
        let args = gh_args(true, "repos/o/r/tags?per_page=100", ".[] | {name}");
        let found = programs
            .run(Program::Gh, &args, BUDGET.command, LIST)
            .expect("ran");
        assert_eq!(
            github::answer(&found, WALL),
            Answer::Done("{\"name\":\"v1\",\"commit\":{\"sha\":\"x\"}}\n\n".to_owned())
        );
        let args = registry::VERSION_ARGS.map(str::to_owned);
        let found = programs
            .run(Program::Skopeo, &args, BUDGET.command, registry::LIMITS)
            .expect("ran");
        assert!(registry::check_version(&found).is_ok(), "{found:?}");
    }
}
