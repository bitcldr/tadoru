//! The task that keeps the sources current.
//!
//! One pass per interval, one source at a time. A pass fetches a body, reads it with the
//! `blocklist` reader, and says what it found. The gates, the artifact on disk, the compiled
//! sets the query path reads and the records an operator asks about are
//! `02-atomic-list-compilation.md`, and this is the shape they grow into.
//!
//! What it does today: it fetches a source, reads it, gates it on six numbers, compiles it, makes
//! the compiled set current and writes the pair to disk, so a name in a list is blocked from the
//! pass that read it and from the first query after a restart. Each source has its own due time,
//! from its own setting or from the expiry its publisher declares. What it does not do yet: one
//! pass at a time with a manual refresh, and the two operator routes.
//!
//! Sequential rather than parallel. Three lists are three fetches of a few megabytes and one
//! sort each, and doing them together on a machine with one core is how a refresh becomes
//! something an operator notices.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use blocklist::record::Unreached;
use blocklist::{Compiled, Compiler, Counts, Rules, Sources, artifact, gate, record};
use config::blocking::{Origin, Source};
use config::{Live, Roots};
use sha2::Digest as _;

use crate::fetch::{Asking, Fetched, Fetcher, Password, Problem, Way};
use crate::store;

/// How long to wait before trying a source that did not arrive.
///
/// A boot often runs before the network is up. `02-atomic-list-compilation.md` makes this a
/// backoff per source, and one short wait for the whole pass is what this slice has.
pub const RETRY: Duration = Duration::from_secs(30);

/// How long between passes, where nothing says otherwise.
///
/// Both publishers declare an expiry of hours, and the lists change daily. A day is the
/// number that costs a publisher the least while keeping a list fresh enough to be worth
/// having. It is the default for `refresh_hours`, and it is also what this task waits when no
/// source is configured at all.
pub const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// The most of the interval that jitter adds, as a fraction.
///
/// Every Tadoru fetching one list at midnight is a bill somebody else pays.
const JITTER: u32 = 10;

/// How long one fetch may take.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// What one pass did with one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The body was read and compiled, and this is what it held.
    ///
    /// The checksum is the body's, so a pass can see two sources holding one list. Two names for
    /// one list counts its names twice in every report, which is a mistake and not a hazard.
    Read {
        counts: Counts,
        body: blocklist::Checksum,
        /// Whether this pass asked the source for the body it read.
        ///
        /// False where the body was already on disk and this build compiled it again, which is what
        /// a change to the reader causes. That is not a check of the source, and a record that
        /// counted it as one would report a host that has been down for a week as fresh. Found by
        /// review.
        asked: bool,
        /// Whether the content also reached the disk.
        ///
        /// A write that fails leaves the set current in memory and nothing on disk, so the record
        /// says which. Found by review.
        stored: bool,
        /// The expiry the publisher declared in the body's own header, in minutes.
        ///
        /// What shortens this source's interval, where the publisher asks for less than the
        /// configuration does.
        expires: Option<u32>,
        /// When the body this compiled arrived, in seconds since the epoch.
        ///
        /// The body's own age, which is a different question from when a pass last worked. A body
        /// compiled again out of the one on disk keeps the time that body arrived.
        fetched: i64,
    },
    /// The origin says the body this server has is current. Nothing was read.
    ///
    /// It carries the checksum of the body on disk, so two sources that both answer 304 for ever
    /// are still seen as two names for one list. Only a pass that read something counted before,
    /// and a stable duplicate never reads anything. Found by review.
    Unchanged {
        body: Option<blocklist::Checksum>,
        /// The expiry the stored body's own header declared, in minutes. A 304 reads no header, so
        /// this is the one the artifact remembers.
        expires: Option<u32>,
        /// When the body this source serves arrived, which is not now.
        fetched: Option<i64>,
    },
    /// The body arrived and is not a list this server will use.
    ///
    /// The gate's own value rather than its message. The attempt record and the API both carry the
    /// numbers, and turning them into a sentence here would leave nothing to carry.
    /// Found by review.
    Refused {
        why: gate::Refusal,
        /// The body a gate refused, where this server read one whole.
        ///
        /// It is what `tadoru blocklist accept` names, and what makes a source publishing the same
        /// refused body every hour one line in a record rather than a mystery. `None` where the
        /// refusal happened before a whole body arrived, which is the size gate.
        body: Option<blocklist::Checksum>,
        /// The expiry the publisher declared in the body this refused, in minutes.
        ///
        /// A refused body still says when the publisher changes their file, and the fix for
        /// whatever the gate refused arrives on that cadence. So a list declaring an hour is asked
        /// again in an hour rather than tomorrow. `None` where no header was read, which is a
        /// refusal from before the body was whole.
        expires: Option<u32>,
    },
    /// The source could not be reached at all, with the kind that a role below admin reads in place
    /// of the text.
    Unreachable(Unreached, String),
    /// The list file of a source with a `path` is not in the revision that runs, or does not read
    /// as the revision recorded it.
    ///
    /// A revision is immutable, so a file that it does not hold is not there half a minute later
    /// either, and a damaged generation stays damaged until somebody restores it. So this waits the
    /// ordinary interval of the source, as a refusal does, rather than the half minute of a host
    /// that did not answer. A revision that brings the file makes the source due at once anyway,
    /// because its list file changed. The record calls it `unreachable`, as before.
    NoFile(String),
    /// A body arrived and this build could not read it.
    ///
    /// The host answered, so this is a defect here rather than a problem there, and an operator
    /// reading a record needs to know which. Found by review of one state that covered both.
    Failed(String),
}

/// How long until this source is read again.
///
/// Three numbers, and the order between them is the rule.
/// A number on the source itself wins over everything: that is
/// an operator naming a cadence for one list. Otherwise the file's own number is the interval, and
/// an expiry the publisher declares shortens it where the publisher asks for less. A longer expiry
/// changes nothing, because the file is what this machine can afford.
///
/// The floor is the file's `min_refresh_minutes`, so a list declaring five minutes is read hourly
/// rather than twelve times an hour.
fn interval_for(
    source: &Source,
    blocking: &config::blocking::Blocking,
    declared: Option<u32>,
) -> Duration {
    if let Some(every) = source.refresh() {
        return every;
    }
    let configured = blocking.refresh();
    let Some(minutes) = declared else {
        return configured;
    };
    let asked = Duration::from_secs(u64::from(minutes) * 60);
    // Shorter than the file asks for, and never shorter than the floor.
    configured.min(asked).max(blocking.refresh_floor())
}

/// The expiry a publisher declared, where this pass read one.
fn declared_expiry(outcome: &Outcome) -> Option<u32> {
    match outcome {
        Outcome::Read { expires, .. } => *expires,
        Outcome::Unchanged { expires, .. } => *expires,
        Outcome::Refused { expires, .. } => *expires,
        Outcome::Unreachable(..) | Outcome::NoFile(_) | Outcome::Failed(_) => None,
    }
}

/// Why a stored set of a source with a `path` is not the set of the list file of a revision.
///
/// A start serves a stored set of a list file only where the file that the revision holds is the
/// body that the set was compiled from (`11-console-parity/02-allow-and-block-lists.md`, "The
/// start"). Each of these leaves the source to the first pass.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotTheFile {
    /// The revision holds no file at the path of the source.
    #[error("revision {revision} holds no file at {path}")]
    Absent { revision: u64, path: PathBuf },
    /// The revision has a file there, and it does not read as the revision recorded it.
    #[error("the file {path} of revision {revision} does not read: {why}")]
    Unreadable {
        revision: u64,
        path: PathBuf,
        why: String,
    },
    /// The file of the revision is another body than the one the stored set was compiled from.
    #[error("the stored set was compiled from another file than {path} of revision {revision}")]
    Other { revision: u64, path: PathBuf },
    /// Another revision went in force before the fetch of a pass of `revision` started, so the
    /// pass fetches nothing, and the revision that runs reads the source again.
    #[error(
        "revision {revision} no longer runs, so the source is read again under the one that runs"
    )]
    Overtaken { revision: u64 },
}

/// The blake3 of the list file at `path` of `revision`, read with
/// [`config::ConfigManager::file_of`], which holds it to the manifest. A read of up to the bound of
/// a list file, so a caller on a runtime runs it on a blocking thread.
fn revision_file(
    manager: &config::ConfigManager,
    revision: u64,
    path: &std::path::Path,
) -> Result<blocklist::Checksum, NotTheFile> {
    match manager.file_of(revision, path) {
        Ok(Some(bytes)) => Ok(blocklist::Checksum::new(*blake3::hash(&bytes).as_bytes())),
        Ok(None) => Err(NotTheFile::Absent {
            revision,
            path: path.to_path_buf(),
        }),
        Err(error) => Err(NotTheFile::Unreadable {
            revision,
            path: path.to_path_buf(),
            why: error.to_string(),
        }),
    }
}

/// `body` against the file of `revision` that `file` says, at `path`.
fn judged(
    file: Result<blocklist::Checksum, NotTheFile>,
    revision: u64,
    path: &std::path::Path,
    body: &blocklist::Checksum,
) -> Result<(), NotTheFile> {
    match file? == *body {
        true => Ok(()),
        false => Err(NotTheFile::Other {
            revision,
            path: path.to_path_buf(),
        }),
    }
}

/// The list files of one revision, as a start holds a stored set to them.
///
/// One rule for [`load`] and for `tadoru blocklist status` with the server stopped, so the two
/// cannot disagree (review LS2-C3-002, decisions 427 and 429). Where the stored body is in memory,
/// the SHA-256 of the body against the digest of the file in the recorded manifest of the revision
/// decides, with no read of the file. That manifest is what `verified_current` checked the
/// generation against before a start loads. Where the body is not in memory, or the record does not
/// read, the file is read with [`config::ConfigManager::file_of`] and its blake3 is compared with
/// the `record.body` of the artifact. Each path is read once, so sources that share a file cost one
/// read, and each source compares its own body.
///
/// It reads files of up to the bound of a list file, so a caller on a runtime runs it on a blocking
/// thread.
pub struct RevisionFiles {
    manager: Arc<config::ConfigManager>,
    revision: u64,
    /// The digests of the recorded manifest, read at the first need: `None` until then, and
    /// `Some(None)` where the record did not read.
    recorded: Option<Option<config::generation::Digests>>,
    /// The blake3 of each file of the revision that was read, or why it did not read, by path.
    files: std::collections::BTreeMap<PathBuf, Result<blocklist::Checksum, NotTheFile>>,
}

impl RevisionFiles {
    /// The files of `revision`, with nothing read yet.
    pub fn new(manager: Arc<config::ConfigManager>, revision: u64) -> Self {
        Self {
            manager,
            revision,
            recorded: None,
            files: std::collections::BTreeMap::new(),
        }
    }

    /// The digests of the recorded manifest, or `None` where the record does not read.
    fn recorded(&mut self) -> Option<&config::generation::Digests> {
        if self.recorded.is_none() {
            self.recorded = Some(self.manager.recorded_digests(self.revision).ok());
        }
        self.recorded.as_ref().and_then(Option::as_ref)
    }

    /// The blake3 of the file at `path` of the revision, read once.
    fn file(&mut self, path: &std::path::Path) -> Result<blocklist::Checksum, NotTheFile> {
        let (manager, revision) = (&self.manager, self.revision);
        self.files
            .entry(path.to_path_buf())
            .or_insert_with(|| revision_file(manager, revision, path))
            .clone()
    }

    /// Whether the stored set of `source` serves under this revision: `stored` is the stored body
    /// where it is in memory, and `body` the `record.body` of the artifact. A source with a `url`
    /// has no file, and passes.
    pub fn matches(
        &mut self,
        source: &Source,
        stored: Option<&[u8]>,
        body: &blocklist::Checksum,
    ) -> Result<(), NotTheFile> {
        let Some(path) = source.list_path() else {
            return Ok(());
        };
        let revision = self.revision;
        // `store::held` gives the body only where its blake3 is `record.body`, so the body is the
        // one the set was compiled from. Not `list_digest`: `snapshot_of` reads the generation
        // again with no look at the manifest, so a file replaced after the check can be what that
        // digest describes (review LS2-C2-001).
        if let Some(bytes) = stored
            && let Some(digests) = self.recorded()
        {
            return match digests.get(&path) {
                Some(digest) if <[u8; 32]>::from(sha2::Sha256::digest(bytes)) == *digest => Ok(()),
                Some(_) => Err(NotTheFile::Other { revision, path }),
                None => Err(NotTheFile::Absent { revision, path }),
            };
        }
        let file = self.file(&path);
        judged(file, revision, &path, body)
    }

    /// Whether the checkout holds another file at `path` than the revision: an edit, a creation or
    /// a deletion made by hand that the next start judges, by its reconcile.
    ///
    /// It says that the two differ, and nothing of what the start makes of it: the reconcile can
    /// take the edit or refuse it, for a reason of this file or of another. The checkout is
    /// compared with the recorded manifest, so a damaged file of the generation hides no edit
    /// (review LS2-C3-003). Where the record does not read, it is compared with the file of the
    /// generation, and a file there that does not read is no edit: that is damage, which
    /// [`RevisionFiles::matches`] reports. Reads of up to the bound of a file at `path`.
    pub fn edit_waits(&mut self, path: &std::path::Path) -> bool {
        let checkout = checkout_file(&self.manager.roots().config.path, path);
        if let Some(digests) = self.recorded() {
            return match (digests.get(path), checkout) {
                (Some(digest), InCheckout::File { sha256, .. }) => *digest != sha256,
                (None, InCheckout::Absent) => false,
                _ => true,
            };
        }
        match (self.file(path), checkout) {
            (Ok(running), InCheckout::File { blake3, .. }) => running != blake3,
            (Err(NotTheFile::Absent { .. }), InCheckout::Absent) => false,
            (Err(NotTheFile::Unreadable { .. }), _) => false,
            _ => true,
        }
    }
}

/// What the checkout in the config root holds at one path, as the walk would read it.
enum InCheckout {
    /// A file, with the two hashes that a revision is compared by.
    File {
        blake3: blocklist::Checksum,
        sha256: [u8; 32],
    },
    /// No file there.
    Absent,
    /// A file past the bound of its kind, or one that does not read, or a link on the way to it.
    Unusable,
}

/// The file at `path` of the checkout, opened with no link followed at any step and read to the
/// bound of a file at that place (`config::max_bytes_of`), as the walk of the config root bounds it.
fn checkout_file(root: &std::path::Path, path: &std::path::Path) -> InCheckout {
    if let Err(error) = std::fs::symlink_metadata(root.join(path))
        && error.kind() == std::io::ErrorKind::NotFound
    {
        return InCheckout::Absent;
    }
    match read_source(root, path, config::max_bytes_of(path)) {
        Ok(bytes) => InCheckout::File {
            blake3: blocklist::Checksum::new(*blake3::hash(&bytes).as_bytes()),
            sha256: sha2::Sha256::digest(&bytes).into(),
        },
        Err(Problem::TooLarge { .. } | Problem::Unreachable(..)) => InCheckout::Unusable,
    }
}

/// Publish what is already on disk, so a start blocks before it fetches anything.
///
/// Only a pair whose fingerprint is the one this revision names. A set compiled under other
/// settings is not the set this revision asked for, so it waits for the pass to compile the body
/// again. And for a source with a `path`, only a pair compiled
/// from the list file that `revision` holds.
///
/// `revision` is the one that [`config::ConfigManager::verified_current`] answered, and `blocking`
/// its `blocking.toml`, from [`config::ConfigManager::snapshot_of`]. A source with nothing usable is
/// left to the pass that follows. Nothing here is an error: a first start has nothing on disk, and
/// that is the ordinary case rather than a fault.
pub async fn load(
    manager: &Arc<config::ConfigManager>,
    revision: u64,
    blocking: &config::blocking::Blocking,
    held: &Arc<ArcSwap<Sources>>,
) -> std::collections::BTreeMap<blocklist::SourceId, i64> {
    let roots = manager.roots();
    // When the body behind each set that loaded arrived. It is what a report says about the age of
    // the content, and it has to come from the artifact that loaded rather than from the record of
    // the last pass: a pass whose artifact write failed left a record about a body that never
    // reached the disk, and a restart then serves the older one. Found by review.
    let mut loaded = std::collections::BTreeMap::new();
    // The list files of the revision, as a start holds a stored set to them.
    let mut files = RevisionFiles::new(Arc::clone(manager), revision);
    for source in blocking.sources() {
        let state = roots.state.path.clone();
        let id = source.id().clone();
        let read = tokio::task::spawn_blocking(move || store::held(&state, &id)).await;
        let found = match read {
            Ok(Ok(found)) => found,
            Ok(Err(missing)) => {
                if missing.worth_saying() {
                    tracing::warn!(
                        source = source.id().as_str(),
                        reason = %missing,
                        "a blocklist source's stored content was not used"
                    );
                }
                continue;
            }
            Err(error) => {
                tracing::warn!(
                    source = source.id().as_str(),
                    reason = %ended(&error),
                    "reading a blocklist source from disk did not finish"
                );
                continue;
            }
        };
        if found.artifact.inputs != source.inputs() {
            tracing::info!(
                source = source.id().as_str(),
                "the stored blocklist was compiled under other settings, so it is read again"
            );
            continue;
        }

        let counts = found.artifact.counts;
        let arrived = found.artifact.record.fetched;
        let declared = found.artifact.record.declared;
        let body = found.artifact.record.body;
        let compiled = found.artifact.compiled(source.scope());
        // The numbers this configuration holds a source to, against the artifact's own counts. An
        // operator who lowered a limit while the server was stopped, and a pass that published under
        // a revision that is over, both leave an artifact this configuration would refuse. Serving it
        // because it is on disk is how a limit stops meaning anything. The continuity share is not in
        // it: nothing is serving yet to compare with. Found by review.
        if let Err(why) = gate::admissible_stored(
            &counts,
            &compiled,
            source.action(),
            declared,
            &blocking.limits_for(source),
        ) {
            tracing::info!(
                source = source.id().as_str(),
                reason = %why,
                "the stored blocklist is not one this configuration would serve, so it is read again"
            );
            continue;
        }
        // The list file of the running revision. A crash between an upload and
        // its pass, a rollback to an older file, and a hand edit that the watcher refused each leave
        // a stored set of another file.
        if source.list_path().is_some() {
            // On a blocking thread: a read of the record, and up to 16 MiB of a read and a hash.
            let checked = source.clone();
            let stored = found.body;
            let judging = tokio::task::spawn_blocking(move || {
                let matched = files.matches(&checked, stored.as_deref(), &body);
                (files, matched)
            })
            .await;
            let matched = match judging {
                Ok((back, matched)) => {
                    files = back;
                    matched
                }
                Err(error) => {
                    files = RevisionFiles::new(Arc::clone(manager), revision);
                    Err(NotTheFile::Unreadable {
                        revision,
                        path: source.list_path().unwrap_or_default(),
                        why: format!("the read did not finish: {}", ended(&error)),
                    })
                }
            };
            if let Err(why) = matched {
                tracing::info!(
                    source = source.id().as_str(),
                    reason = %why,
                    "the stored blocklist is not the list file of the running revision, so it is \
                     read again"
                );
                continue;
            }
        }
        loaded.insert(source.id().clone(), arrived);
        held.store(Arc::new(held.load().with(Arc::new(compiled))));
        tracing::info!(
            source = source.id().as_str(),
            rules = counts.rules,
            "a blocklist source was served from disk"
        );
    }
    loaded
}

/// Where the bytes of this pass came from.
///
/// Three doors and not two. A stored body is the case a 304 answer opens after a change to the
/// reader: the body on disk is current, and the compiled set beside it was made under settings
/// this build is no longer running.
enum Arrived {
    /// A body that arrived over the network, with what the origin said about it.
    Body {
        bytes: Vec<u8>,
        etag: Option<String>,
        modified: Option<String>,
        /// The URL that answered, which is the last hop rather than the one asked for.
        from: String,
    },
    /// The list file of the revision of the pass, read from its generation.
    File { bytes: Vec<u8> },
    /// The body already on disk, with the record it came with.
    Stored {
        bytes: Vec<u8>,
        record: artifact::Record,
    },
}

/// Run a pass for every source the current revision names, then wait, forever.
///
/// The first pass is immediate and unjittered: an operator who names a list wants to know now
/// whether this machine can fetch it.
/// Whoever is passing over the sources, so two passes never run at once.
///
/// One pass at a time and the sources inside it in order. The
/// reason is not correctness of the map: a pass publishes one source at a time and the gates hold
/// each body to what is serving. It is the machine. A sweep is a fetch and a sort per source, and two
/// sweeps at once on a homelab is a refresh an operator notices in their answers.
///
/// The refresh task holds it for a whole sweep. A refresh somebody asks for while a sweep runs is
/// refused rather than queued: a caller who waited would hold a request open for as long as a sweep
/// takes, and the honest answer is "a pass is running, and it is doing what you asked".
#[derive(Debug)]
pub struct Passing {
    /// One permit. `Semaphore` rather than a `Mutex`, because the interesting operation is
    /// `try_acquire`: a caller that cannot have it needs to be told so rather than to wait.
    ///
    /// Behind its own pointer, so a permit can be owned by the task that holds the pass rather than
    /// borrowed from this value.
    one: Arc<tokio::sync::Semaphore>,
    /// How many times `hold` began to wait, so a test knows the timer is in the queue rather than
    /// guessing it from a yield.
    #[cfg(test)]
    queued: tokio::sync::watch::Sender<usize>,
}

impl Default for Passing {
    fn default() -> Self {
        Self::new()
    }
}

impl Passing {
    /// Nobody passing.
    #[must_use]
    pub fn new() -> Self {
        Self {
            one: Arc::new(tokio::sync::Semaphore::new(1)),
            #[cfg(test)]
            queued: tokio::sync::watch::Sender::new(0),
        }
    }

    /// Wait for the pass to be ours, which is what the refresh task does.
    ///
    /// `None` where the guard was closed, which nothing does today.
    ///
    /// A waiter in the queue of the semaphore gets the permit as it is released, before a later
    /// `try_hold` can take it: tokio hands a released permit to the queue first, and adds it back
    /// to the count only when the queue is empty. So a timer that waits for a refresh of every
    /// source runs next, and a second refresh that arrives as the first ends is refused.
    pub async fn hold(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        #[cfg(not(test))]
        let held = self.one.acquire().await;
        #[cfg(test)]
        let held = self.counted().await;
        held.ok()
    }

    /// The same wait, counted in `queued` at the moment it joins the queue.
    #[cfg(test)]
    async fn counted(&self) -> Result<tokio::sync::SemaphorePermit<'_>, tokio::sync::AcquireError> {
        let mut acquire = std::pin::pin!(self.one.acquire());
        // One poll first. Where it does not finish, this waiter is in the queue from here on.
        let first = std::future::poll_fn(|cx| match acquire.as_mut().poll(cx) {
            std::task::Poll::Ready(held) => std::task::Poll::Ready(Some(held)),
            std::task::Poll::Pending => std::task::Poll::Ready(None),
        })
        .await;
        if let Some(held) = first {
            return held;
        }
        self.queued.send_modify(|count| *count += 1);
        acquire.await
    }

    /// [`Passing::hold`] as an owned permit, for a pass that runs in a task of its own.
    pub async fn hold_owned(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.one).acquire_owned().await.ok()
    }

    /// Take the pass where nobody else has it, and answer `None` where somebody has.
    ///
    /// What a refresh somebody asked for calls, so the answer to "refresh this now" during a sweep
    /// is a refusal an operator can read rather than a wait.
    ///
    /// The permit is owned rather than borrowed, because the pass it guards runs in a task of its
    /// own. A request that goes away cancels its handler, and a borrowed permit would go with the
    /// handler while the pass it started carried on. Found by review.
    pub fn try_hold(self: &Arc<Self>) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(self).one_owned()
    }

    /// The permit as an owned handle, which needs the `Arc` itself.
    fn one_owned(self: Arc<Self>) -> Option<tokio::sync::OwnedSemaphorePermit> {
        // A semaphore inside an `Arc<Passing>` is not an `Arc<Semaphore>`, and `try_acquire_owned`
        // wants the second. So the guard owns its semaphore behind its own pointer.
        Arc::clone(&self.one).try_acquire_owned().ok()
    }
}

/// Everything one pass over one source needs, in one handle.
///
/// The refresh task holds it and so does the API: a refresh somebody asks for is the same pass on the
/// same source with the same publishing rules, and two copies of that would be two places to forget a
/// rule.
pub struct Refresher {
    /// The configuration, and the lock that keeps a revision still while a set is published.
    live: Arc<Live>,
    /// The generations, which a pass reads a list file from, and the roots.
    manager: Arc<config::ConfigManager>,
    /// The HTTPS client, where this machine has a certificate store this build can read.
    fetcher: Option<Fetcher>,
    /// The password of the proxy, which each hop of a fetch reads before its tunnel. The routes
    /// come from the snapshot of each pass, the revision whose list file it reads, so a pass never
    /// takes the routes of another revision.
    password: Password,
    /// The compiled sets the query path reads.
    held: Arc<ArcSwap<Sources>>,
    /// What the last pass over each source did, in memory.
    reported: Arc<ArcSwap<record::Records>>,
    /// When the timer reads each source next, as the sweep sets each deadline.
    /// Only the sweep writes it, so a refresh somebody asks for moves no time in it.
    next_reads: ArcSwap<NextReads>,
    /// One pass at a time.
    passing: Arc<Passing>,
    /// What the log last said of a list file that the revision lacks or holds damaged, by source,
    /// so it says it once rather than at each pass.
    warned: Warned,
    /// The source whose pass panics, which is how a test reaches the answer a panic gives.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    panic_at: std::sync::OnceLock<blocklist::SourceId>,
    /// The source whose pass waits, with what it adds a permit to as it starts to wait and what it
    /// waits for. How a test holds a run in the middle.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    wait_at: std::sync::OnceLock<Waiting>,
    /// The same for a pass of the sweep, which a test holds before its read. No
    /// pass that somebody asked for waits on it.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    sweep_waits_at: std::sync::OnceLock<Waiting>,
}

/// The source of `Refresher::wait_at`, the permit it adds as it waits, and the permit it waits for.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
type Waiting = (
    blocklist::SourceId,
    Arc<tokio::sync::Semaphore>,
    Arc<tokio::sync::Semaphore>,
);

/// What a refresh somebody asked for did.
#[derive(Debug)]
pub enum Refreshed {
    /// The pass ran, and this is the record of it.
    Ran(Box<record::Attempt>),
    /// The running configuration does not name that source.
    Unknown,
    /// A pass is already running, so this one was not started.
    ///
    /// Refused rather than queued. A caller who waited would hold a request open for as long as a
    /// sweep takes, and the honest answer is that a pass is running and it is doing what they asked.
    Busy,
    /// The source names a body to accept and the record names none.
    ///
    /// An accept is about a body an operator read the numbers of. With nothing refused there is
    /// nothing they can have looked at.
    NothingRefused,
    /// The pass ended without an answer, which is a panic inside it.
    ///
    /// A caller gets a failure rather than a wait that never ends. What happened is in the log, where
    /// the panic itself is.
    Failed,
    /// The body the caller named is not the one this source has refused.
    ///
    /// A sweep between them reading the number and asking for it refused a different body. What they
    /// looked at is gone, so the answer names what is refused now and they can look again.
    NotThatBody {
        /// The body the record holds as refused now.
        refused: Box<blocklist::Checksum>,
    },
    /// The configuration moved while the pass ran, so nothing was kept for it.
    Superseded,
}

/// What [`Refresher::accept_after`] did by its deadline.
#[derive(Debug)]
pub enum Accepting {
    /// The guard of the pass was not free by the deadline, so no pass started, and none starts
    /// for this accept.
    NotStarted,
    /// The pass started, in a task of its own that holds the guard, and runs to its end whether
    /// or not anybody waits for it.
    Started(AcceptPass),
}

/// An accept pass that runs.
#[derive(Debug)]
pub struct AcceptPass(tokio::sync::oneshot::Receiver<Refreshed>);

impl AcceptPass {
    /// What the pass did, once it ends: `Failed` where it panicked.
    pub async fn finished(self) -> Refreshed {
        self.0.await.unwrap_or(Refreshed::Failed)
    }
}

/// What a refresh of every source did.
#[derive(Debug)]
pub enum RefreshedAll {
    /// The run went over every source the revision named when it started, in the order of
    /// `blocking.toml`.
    Ran(Vec<SourceRefresh>),
    /// A pass is already running, so this run was not started: the sweep of the timer, a refresh of
    /// one source, or another refresh of every source.
    Busy,
    /// The run ended without an answer, which is a panic inside it. The log carries it.
    ///
    /// The sources before the one that panicked keep what their passes did: their sets serve and
    /// their records are written, so the list of sources shows them.
    Failed,
}

/// What a refresh of every source did with one of them.
#[derive(Debug)]
pub struct SourceRefresh {
    /// The source, as the revision named it when the run started.
    pub id: blocklist::SourceId,
    /// What its pass did.
    pub outcome: SourceRefreshed,
}

/// What the pass of one source did, inside a refresh of every source.
#[derive(Debug)]
pub enum SourceRefreshed {
    /// The pass ran, and this is the record of it. A body the gates refused and a host that did not
    /// answer are here too, and the record says which.
    Ran(Box<record::Attempt>),
    /// The revision still names the source, and its address, its compile settings or its numbers
    /// changed while its pass ran. So nothing was kept for it.
    Superseded,
    /// The running revision no longer names the source.
    Removed,
}

/// What one pass over a source that the revision names did.
///
/// Narrower than `Refreshed`, because a pass that runs cannot be busy or have nothing to accept.
enum Passed {
    /// The pass ran, and this is the record of it.
    Ran(Box<record::Attempt>),
    /// The configuration moved while the pass ran, so nothing was kept for it.
    Superseded,
}

/// The bodies a run has met so far, by checksum, and the first source that held each.
type Bodies = std::collections::BTreeMap<blocklist::Checksum, blocklist::SourceId>;

/// Run `work` in a task of its own that owns the pass, and answer what it returned.
///
/// A request that goes away cancels its handler, and a pass that went with it would leave a set
/// published with no record of it. So the task owns the permit and finishes either way, and the
/// permit goes when it ends, before the answer. `None` where the task ended without an answer, which
/// is a panic inside it.
async fn owning<T: Send + 'static>(
    pass: tokio::sync::OwnedSemaphorePermit,
    work: impl Future<Output = T> + Send + 'static,
) -> Option<T> {
    let (answer, wait) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let done = work.await;
        drop(pass);
        let _ = answer.send(done);
    });
    wait.await.ok()
}

impl Refresher {
    /// A handle over the state one pass needs, whose fetches leave this machine by the routes of
    /// the revision of each pass and with `password`.
    #[must_use]
    pub fn new(
        live: Arc<Live>,
        manager: Arc<config::ConfigManager>,
        fetcher: Option<Fetcher>,
        held: Arc<ArcSwap<Sources>>,
        reported: Arc<ArcSwap<record::Records>>,
        passing: Arc<Passing>,
        password: Password,
    ) -> Self {
        Self {
            live,
            manager,
            fetcher,
            password,
            held,
            reported,
            next_reads: ArcSwap::from_pointee(NextReads::default()),
            passing,
            warned: Warned::default(),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            panic_at: std::sync::OnceLock::new(),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            wait_at: std::sync::OnceLock::new(),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            sweep_waits_at: std::sync::OnceLock::new(),
        }
    }

    /// When the timer reads each source next, as the sweep last set it. A route filters each one
    /// against its own snapshot with [`NextReads::next_at`].
    #[must_use]
    pub fn next_reads(&self) -> Arc<NextReads> {
        self.next_reads.load_full()
    }

    /// Make every pass over `id` in a refresh somebody asked for panic, and no pass of the sweep.
    /// It is armed once: a second call panics, and the first one holds.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn panic_at(&self, id: blocklist::SourceId) {
        if self.panic_at.set(id).is_err() {
            panic!("armed once");
        }
    }

    /// Make every pass over `id` in a refresh somebody asked for add a permit to `entered`, then
    /// wait for a permit of `gate` and give it back. No pass of the sweep waits. It is armed once: a
    /// second call panics, and the first one holds.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn wait_at(
        &self,
        id: blocklist::SourceId,
        entered: Arc<tokio::sync::Semaphore>,
        gate: Arc<tokio::sync::Semaphore>,
    ) {
        if self.wait_at.set((id, entered, gate)).is_err() {
            panic!("armed once");
        }
    }

    /// Make every pass of the sweep over `id` add a permit to `entered`, then wait for a permit of
    /// `gate` and give it back, before its read. No pass that somebody asked for waits. It is armed
    /// once: a second call panics, and the first one holds.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn sweep_waits_at(
        &self,
        id: blocklist::SourceId,
        entered: Arc<tokio::sync::Semaphore>,
        gate: Arc<tokio::sync::Semaphore>,
    ) {
        if self.sweep_waits_at.set((id, entered, gate)).is_err() {
            panic!("armed once");
        }
    }

    /// A build without debug assertions holds none of the hooks above. Twins of their names make such a
    /// build fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn panic_at(&self) {}

    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn wait_at(&self) {}

    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn sweep_waits_at(&self) {}

    /// One pass over one source, now, because somebody asked for it.
    ///
    /// `accept` makes it a pass that takes the body the record refused: the four content gates are
    /// not asked again, and the body that arrives has to be the one whose checksum the record named
    /// (`blocklist::gate::Limits::accepted`).
    ///
    /// It does not move the source's own due time. A refresh somebody asked for is extra rather than
    /// a reschedule, so the sweep still reads the source when it was going to.
    /// It runs in a task of its own that owns the pass (`owning`), so a caller that goes away does
    /// not stop it in the middle of a publish. Found by review.
    pub async fn one(
        self: &Arc<Self>,
        id: &blocklist::SourceId,
        accept: Option<blocklist::Checksum>,
    ) -> Refreshed {
        let Some(pass) = self.passing.try_hold() else {
            return Refreshed::Busy;
        };
        let refresher = Arc::clone(self);
        let id = id.clone();
        owning(pass, async move { refresher.pass_once(&id, accept).await })
            .await
            .unwrap_or(Refreshed::Failed)
    }

    /// The pass of an upload that names `accept` (`11-console-parity/02-allow-and-block-lists.md`,
    /// "A smaller list"): one pass over `id` that takes the body `checksum`, pinned to `revision`,
    /// the revision of the upload.
    ///
    /// It waits for the guard of the pass by `deadline`, where [`Refresher::one`] refuses at once,
    /// and reads the clock before the wait and once it holds the guard, because a wait with a timer
    /// takes a free guard after the deadline too. With no guard by the deadline it
    /// is [`Accepting::NotStarted`], and nothing runs. With the guard, the pass runs in a task of its
    /// own, and its end comes through [`AcceptPass::finished`].
    ///
    /// It does not look for a refusal of `checksum` in the record, as an accept of `one` does: the
    /// check of the upload was that refusal. It publishes nothing and records
    /// nothing where another revision runs, where the file does not hash to `checksum`, or where the
    /// revision moves during the pass, and then answers `Superseded`. Its disk output replaces the
    /// pair on disk only when its set is published.
    pub async fn accept_after(
        self: &Arc<Self>,
        id: &blocklist::SourceId,
        revision: u64,
        checksum: blocklist::Checksum,
        deadline: tokio::time::Instant,
    ) -> Accepting {
        if tokio::time::Instant::now() >= deadline {
            return Accepting::NotStarted;
        }
        let pass = match tokio::time::timeout_at(deadline, self.passing.hold_owned()).await {
            Ok(Some(pass)) => pass,
            Ok(None) | Err(_) => return Accepting::NotStarted,
        };
        // A guard that was free comes back from the wait even past its deadline.
        if tokio::time::Instant::now() >= deadline {
            drop(pass);
            return Accepting::NotStarted;
        }
        let refresher = Arc::clone(self);
        let id = id.clone();
        let (answer, wait) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let done = refresher.pass_pinned(&id, revision, checksum).await;
            drop(pass);
            let _ = answer.send(done);
        });
        Accepting::Started(AcceptPass(wait))
    }

    /// The pass of [`Refresher::accept_after`], with the guard held by its task.
    async fn pass_pinned(
        &self,
        id: &blocklist::SourceId,
        revision: u64,
        checksum: blocklist::Checksum,
    ) -> Refreshed {
        let Some((source, limits, running, way)) = self.named(id) else {
            return Refreshed::Unknown;
        };
        if running != revision {
            return Refreshed::Superseded;
        }
        let records = self.records().await;
        match self
            .pass_named(
                (&source, &way),
                limits,
                revision,
                records,
                Some(checksum),
                None,
                Some(revision),
            )
            .await
        {
            Passed::Ran(attempt) => Refreshed::Ran(attempt),
            Passed::Superseded => Refreshed::Superseded,
        }
    }

    /// One pass over every source, now, because somebody asked for it.
    ///
    /// The pass is held once, for the whole run, so the timer cannot start a sweep in the middle of
    /// it and a refresh of one source during it is refused. The sources are the ones the revision
    /// names as the run starts, in the order of `blocking.toml`, one after the other. Each pass
    /// takes its own snapshot and publishes under `while_current`, the same as `one`: a source whose
    /// settings change before its turn runs under its new settings, and one that changes during its
    /// pass keeps nothing. A source that fails does not stop the run.
    ///
    /// It moves no due time, the same as `one`. It runs in a task of its own that owns the pass, so a
    /// caller that goes away does not stop it.
    pub async fn all(self: &Arc<Self>) -> RefreshedAll {
        let Some(pass) = self.passing.try_hold() else {
            return RefreshedAll::Busy;
        };
        let refresher = Arc::clone(self);
        match owning(pass, async move { refresher.pass_every().await }).await {
            Some(sources) => RefreshedAll::Ran(sources),
            None => RefreshedAll::Failed,
        }
    }

    /// The run of `all`, with the permit already held by the caller's task.
    async fn pass_every(&self) -> Vec<SourceRefresh> {
        // The ids from one snapshot. A source a revision adds during the run is the timer's to read.
        let ids: Vec<blocklist::SourceId> = self
            .live
            .snapshot()
            .blocking
            .sources()
            .iter()
            .map(|source| source.id().clone())
            .collect();
        // Every body of this run is fresh, which is when the comparison of the sweep holds.
        let mut bodies = Bodies::new();
        let mut ran = Vec::with_capacity(ids.len());
        for id in ids {
            let outcome = match self.named(&id) {
                None => SourceRefreshed::Removed,
                Some((source, limits, revision, way)) => {
                    let records = self.records().await;
                    match self
                        .pass_named(
                            (&source, &way),
                            limits,
                            revision,
                            records,
                            None,
                            Some(&mut bodies),
                            None,
                        )
                        .await
                    {
                        Passed::Ran(attempt) => SourceRefreshed::Ran(attempt),
                        // A source that left during its own pass is gone rather than changed, so the
                        // answer does not offer a row for it.
                        Passed::Superseded if self.named(&id).is_none() => SourceRefreshed::Removed,
                        Passed::Superseded => SourceRefreshed::Superseded,
                    }
                }
            };
            ran.push(SourceRefresh { id, outcome });
        }
        ran
    }

    /// The source as the running revision names it, the numbers it is held to, and that revision,
    /// from one snapshot.
    ///
    /// And the way of its fetches: the routes of that revision, with the password of now.
    fn named(&self, id: &blocklist::SourceId) -> Option<(Source, gate::Limits, u64, Way)> {
        let snapshot = self.live.snapshot();
        let source = snapshot
            .blocking
            .sources()
            .iter()
            .find(|source| source.id() == id)?
            .clone();
        let limits = snapshot.blocking.limits_for(&source);
        let way = Way::new(snapshot.node.routes().clone(), self.password.clone())
            .with_rebinding(snapshot.server.rebinding().clone());
        Some((source, limits, snapshot.revision, way))
    }

    /// What every source last did, from the file with anything newer in memory kept.
    ///
    /// The same merge the sweep does, and for the same reason: neither side is authoritative on its
    /// own. The file survives a restart, and the map in memory can hold a pass whose write to the
    /// file failed. Reading the file matters most before the first sweep: a record written from the
    /// empty map would rewrite `attempts.toml` with one source in it and lose the rest. Found by
    /// review.
    async fn records(&self) -> record::Records {
        let state = self.manager.roots().state.path.clone();
        let stored = tokio::task::spawn_blocking(move || store::attempts(&state))
            .await
            .unwrap_or_default();
        let mut records = self.reported.load().as_ref().clone();
        for (id, attempt) in stored {
            if records
                .get(&id)
                .is_none_or(|held| held.checked_at < attempt.checked_at)
            {
                records.insert(id, attempt);
            }
        }
        records
    }

    /// The pass itself, with the permit already held by the caller's task.
    async fn pass_once(
        &self,
        id: &blocklist::SourceId,
        accept: Option<blocklist::Checksum>,
    ) -> Refreshed {
        let Some((source, limits, revision, way)) = self.named(id) else {
            return Refreshed::Unknown;
        };
        let records = self.records().await;

        // The body an operator accepted, which they name rather than this server guessing. The body
        // the record holds has to be that one: a sweep between them reading the number and asking for
        // it can refuse a different body under the same id, and an accept that took "whatever is
        // refused now" would publish a body nobody looked at. Found by review.
        if let Some(named) = accept {
            // The record has to be one about this source as it is configured now, the same rule a
            // report follows. After a change of address or of a compile setting, the refusal that
            // record holds is about another list, and accepting its checksum would publish a body
            // nobody looked at under settings nobody compared it against. Found by review.
            let own = records.get(id).filter(|attempt| {
                attempt.inputs == Some(source.inputs())
                    && attempt.origin.as_deref() == Some(named_origin(&source).as_str())
            });
            match own.and_then(|attempt| attempt.refused) {
                None => return Refreshed::NothingRefused,
                Some(body) if body != named => {
                    return Refreshed::NotThatBody {
                        refused: Box::new(body),
                    };
                }
                Some(_) => {}
            }
        }
        match self
            .pass_named(
                (&source, &way),
                limits,
                revision,
                records,
                accept,
                None,
                None,
            )
            .await
        {
            Passed::Ran(attempt) => Refreshed::Ran(attempt),
            Passed::Superseded => Refreshed::Superseded,
        }
    }

    /// The pass over one source the revision names, and its publish and its record. `revision` is
    /// the revision of the snapshot that named it, whose list file the pass reads.
    ///
    /// `bodies` is the run's list of bodies, where the caller is a refresh of every source. A
    /// refresh of one source passes none and writes no duplicate: that comparison is over the
    /// sources of one run, which is when every checksum is fresh, and carrying an older answer
    /// forward would keep saying "the same body as X" about a body that just changed. Found by review.
    ///
    /// `pin` is the revision that an accept of an upload is held to
    /// ([`Refresher::accept_after`]): the publish keeps the set only where that revision still
    /// runs, its disk output replaces the pair on disk only then, and a body that does not hash to
    /// the checksum it accepts is no change of the record.
    #[allow(clippy::too_many_arguments)]
    async fn pass_named(
        &self,
        (source, way): (&Source, &Way),
        limits: gate::Limits,
        revision: u64,
        mut records: record::Records,
        accepting: Option<blocklist::Checksum>,
        bodies: Option<&mut Bodies>,
        pin: Option<u64>,
    ) -> Passed {
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if self.panic_at.get() == Some(source.id()) {
            panic!("a test asked the pass over this source to panic");
        }
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if let Some((id, entered, gate)) = self.wait_at.get()
            && id == source.id()
        {
            entered.add_permits(1);
            drop(gate.acquire().await);
        }
        let id = source.id();
        let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
        let serving = self.held.load().get(&key).map(|set| set.rules.clone());
        let mut prepared = None;
        let passed = pass_over(
            self.fetcher.as_ref(),
            way,
            source,
            Revision {
                manager: &self.manager,
                number: revision,
            },
            serving.as_ref(),
            limits,
            accepting,
            pin.map(|_| &mut prepared),
        )
        .await;
        // A list file that did not read under a revision that no longer runs: the caller is told
        // that the configuration moved, as after a change of its keys.
        let Some((outcome, mut compiled)) = kept(&self.live, revision, passed) else {
            tracing::debug!(
                source = id.as_str(),
                "a refresh read a list file of a revision that no longer runs, so nothing was \
                 kept for it"
            );
            return Passed::Superseded;
        };
        // A pinned accept whose file does not hash to the checksum it accepts: the body is not the
        // one the upload checked, so nothing of it is kept, not even a record.
        if pin.is_some()
            && matches!(
                &outcome,
                Outcome::Refused {
                    why: gate::Refusal::Changed { .. },
                    ..
                }
            )
        {
            return Passed::Superseded;
        }

        let publishing = matches!(&outcome, Outcome::Read { .. } | Outcome::Unchanged { .. });
        let (still_wanted, replaced) = self.live.while_current(|snapshot| {
            // Pinned, the revision itself: a change of any file during the pass, the same list and
            // settings included, is another revision, whose own pass judges it.
            let wanted = names_as_read(snapshot, source, limits)
                && pin.is_none_or(|pinned| snapshot.revision == pinned);
            let mut replaced = None;
            if wanted
                && publishing
                && let Some(compiled) = compiled.take()
            {
                replaced = Some(
                    self.held
                        .swap(Arc::new(self.held.load().with(Arc::new(compiled)))),
                );
            }
            (wanted, replaced)
        });
        let published = replaced.is_some();
        drop(replaced);
        // The prepared pair of a pinned pass, named where its set was published and removed where it
        // was not, off the runtime and after the lock, while this pass still holds the guard of the
        // passes, so no other pass writes the pair meanwhile (review UA2-001). A crash between the
        // publish and the rename leaves the pair before the accept on disk: the next start serves
        // nothing for the source, and its first pass refuses the list against that pair, so the
        // accept is asked again.
        let committed = match prepared {
            None => None,
            Some(prepared) => {
                #[cfg(test)]
                let held_at = self.manager.roots().state.path.clone();
                tokio::task::spawn_blocking(move || {
                    #[cfg(test)]
                    hooks::commit(&held_at);
                    match published {
                        true => Some(prepared.commit()),
                        false => {
                            drop(prepared);
                            None
                        }
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    Some(Err(Problem::Unreachable(
                        Unreached::Defect,
                        String::from("the write of the pair of the accept did not end"),
                    )))
                })
            }
        };
        let mut outcome = outcome;
        if let (Some(Err(problem)), Outcome::Read { stored, .. }) = (&committed, &mut outcome) {
            tracing::warn!(
                source = id.as_str(),
                reason = %problem,
                "a blocklist source was read and not written to disk, so the next start reads it \
                 again"
            );
            *stored = false;
        }
        say(source, &outcome, &self.warned);

        // The interval the sweep is using, which this pass does not change: a refresh somebody asks
        // for is extra rather than a reschedule. Recording a freshly computed number would put one in
        // the report that the scheduler is not using. Found by review.
        let every = records
            .get(id)
            .and_then(|before| before.interval_minutes)
            .map_or_else(
                || {
                    interval_for(
                        source,
                        &self.live.snapshot().blocking,
                        declared_expiry(&outcome),
                    )
                },
                |minutes| Duration::from_secs(u64::from(minutes) * 60),
            );
        let mut attempt = attempt_of(source, &outcome, records.get(id), every, None);
        metrics::counter!(
            blocklist::telemetry::PASSES,
            "source" => String::from(id.as_str()),
            "outcome" => attempt.state.label(),
        )
        .increment(1);
        if !still_wanted {
            tracing::debug!(
                source = id.as_str(),
                "a refresh finished after the configuration moved on, so nothing was kept for it"
            );
            // And the caller is told, rather than handed a row that shows the old content. What they
            // asked for did not happen. Found by review.
            return Passed::Superseded;
        }
        attempt.duplicate_of = bodies.and_then(|bodies| same_body(bodies, source, &outcome));

        records.insert(id.clone(), attempt.clone());
        self.reported.store(Arc::new(records.clone()));
        let state = self.manager.roots().state.path.clone();
        let written =
            tokio::task::spawn_blocking(move || store::write_attempts(&state, &records)).await;
        if let Ok(Err(problem)) = written {
            tracing::warn!(
                reason = %problem,
                "the record of blocklist attempts was not written"
            );
        }
        Passed::Ran(Box::new(attempt))
    }
}

/// Where a test holds the rename of the pair of a pinned accept, by the state root of its server.
#[cfg(test)]
pub(crate) mod hooks {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender};

    /// A held commit: the state root it is for, who hears that it started, and what lets it go.
    type Hold = (PathBuf, Sender<()>, Receiver<()>);

    static HOLDS: Mutex<Vec<Hold>> = Mutex::new(Vec::new());

    /// Hold the next commit under `state_root`. The first receiver hears that it started, and the
    /// sender lets it go; a commit not let go within 5 seconds goes on by itself.
    pub(crate) fn hold_commit(state_root: &Path) -> (Receiver<()>, Sender<()>) {
        let (started, heard) = std::sync::mpsc::channel();
        let (release, waits) = std::sync::mpsc::channel();
        if let Ok(mut holds) = HOLDS.lock() {
            holds.push((state_root.to_path_buf(), started, waits));
        }
        (heard, release)
    }

    pub(super) fn commit(state_root: &Path) {
        let taken = HOLDS.lock().ok().and_then(|mut holds| {
            let at = holds.iter().position(|(root, _, _)| root == state_root)?;
            Some(holds.remove(at))
        });
        if let Some((_, started, waits)) = taken {
            let _ = started.send(());
            let _ = waits.recv_timeout(std::time::Duration::from_secs(5));
        }
    }
}

/// When one source is next due, and what settings that was decided under.
///
/// The sweep keeps one for each source it read, and publishes them all as [`NextReads`], so a
/// route can say when the next read is (`11-console-parity/02-allow-and-block-lists.md`, "The time
/// of the next read").
///
/// The settings travel with the time because a deadline is only good for the source it was set for.
/// A URL edit, or a change to a setting the compiled bytes depend on, makes the source due now: the
/// old deadline was for the old address. Found by review, which
/// pointed out that fixing a typo in a URL waited a day.
/// The numbers the gates hold the source to are in it for the same reason. An operator who lowers a
/// floor is fixing a refusal they just read, and a version of this that kept the deadline made them
/// wait a day to find out whether the fix worked. Found by review.
#[derive(Debug, Clone)]
struct NextRead {
    /// When the source is next read, on the monotonic clock. A route turns it into a wall time
    /// when it reads it.
    at: tokio::time::Instant,
    /// The fingerprint of the compile settings it was set under.
    inputs: blocklist::Checksum,
    /// The place it was set to read from.
    origin: Origin,
    /// The numbers a body of this source has to pass.
    limits: gate::Limits,
    /// Whether the source was `private`. A change of it makes the source due now, so an admin who
    /// sets it on a list that was refused sees it read at once.
    private: bool,
    /// The digest of the list file of the revision it was set under. A revision with another file
    /// makes the source due now, so an upload is read by the pass that its revision wakes.
    list_digest: Option<[u8; 32]>,
    /// The revision whose list file did not read, where the deadline was set after a pass that found
    /// it missing or damaged ([`Outcome::NoFile`]). Such a deadline stands for that revision alone,
    /// so another revision, a rollback that brings the same bytes back among them, makes the source
    /// due at once.
    unread_in: Option<u64>,
}

impl NextRead {
    /// Whether this deadline is still one for this source under these numbers.
    fn stands_for(&self, source: &Source, limits: gate::Limits) -> bool {
        self.inputs == source.inputs()
            && &self.origin == source.origin()
            && self.limits == limits
            && self.private == source.private()
            && self.list_digest == source.list_digest()
    }
}

/// The deadline of each source that the sweep read, by id, as the sweep last set them.
///
/// Published whole after each change, so a reader takes one consistent map without a lock. It
/// drops the ids that the revision no longer names, as the sweep's own map does.
#[derive(Debug, Clone, Default)]
pub struct NextReads(std::collections::BTreeMap<blocklist::SourceId, NextRead>);

impl NextReads {
    /// When the timer reads `source` next, in seconds since 1970, where `blocking` names it as the
    /// deadline was set for and the deadline is still ahead.
    ///
    /// `None` before the first pass of the sweep over the source, where it is due now, and at once
    /// after a revision changes its place, its list file, its compile settings or the limits of its
    /// gate: the old deadline was for the source as it used to be read.
    ///
    /// The wall time is the clock now plus what is left of the deadline, rounded up to the next
    /// second, so it follows a step of the wall clock and is never in the past while the deadline
    /// is ahead.
    #[must_use]
    pub fn next_at(&self, source: &Source, blocking: &config::blocking::Blocking) -> Option<i64> {
        let next = self.0.get(source.id())?;
        if !next.stands_for(source, blocking.limits_for(source)) {
            return None;
        }
        let left = next
            .at
            .checked_duration_since(tokio::time::Instant::now())?;
        if left.is_zero() {
            return None;
        }
        let seconds = left.as_secs() + u64::from(left.subsec_nanos() > 0);
        Some(unix_time().saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX)))
    }
}

pub async fn keep_current(
    refresher: Arc<Refresher>,
    loaded: std::collections::BTreeMap<blocklist::SourceId, i64>,
) {
    // The same state a refresh somebody asks for uses, because it is the same pass.
    let Refresher {
        live,
        manager,
        fetcher,
        password,
        held,
        reported,
        next_reads,
        passing,
        warned,
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            panic_at: _,
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            wait_at: _,
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        sweep_waits_at,
    } = refresher.as_ref();
    let roots = manager.roots();
    // What is on disk was loaded before the listeners were bound, by the caller. Doing it here
    // would be a window: this task starts after the listeners, so the first queries of every
    // restart would meet no blocklists. Found by review.

    // A change to the configuration wakes this, so a source somebody just named is fetched now
    // rather than at the next interval. Without it, naming a list and watching nothing happen
    // for a day is the first thing an operator meets.
    let mut changed = live.changed();
    let mut ran_for = live.revision();
    // When each source is next due. A source's interval is its own, because a publisher who says
    // their file changes every hour is read hourly while one that changes daily is read daily.
    // A source with no entry here is due now, which is every
    // source of a first pass and every source somebody just named.
    // Each change of it is published to `next_reads`, so a route says when the next read is.
    let mut due: std::collections::BTreeMap<blocklist::SourceId, NextRead> =
        std::collections::BTreeMap::new();
    let publish = |due: &std::collections::BTreeMap<blocklist::SourceId, NextRead>| {
        next_reads.store(Arc::new(NextReads(due.clone())));
    };
    // Whether this is the first sweep of the run, which is the only one whose records come from
    // another run of this server.
    let mut first_sweep = true;
    loop {
        // One pass at a time. Held for the whole sweep, so a refresh somebody asks for while this
        // runs is refused rather than run beside it.
        //
        // Taken before the revision and the sources are read. A sweep that waited through a refresh
        // of every source read them first, then swept a list from minutes before: it fetched a
        // source the revision had dropped, and narrowed the records to a list without the source
        // the revision had added. Found by review.
        // A test of the running binary holds the sweep here while a file it names exists, so a
        // set that a revision no longer names stays in memory for as long as the test looks at the
        // query path (`tadoru/tests/list_delete.rs`, reviews LD-F-002 and LD-G-004). The sweep
        // says that it waits by a second file beside it, `<file>.held`, so the test knows that no
        // run of the sweep is in progress. A build with debug assertions alone reads the variable.
        #[cfg(debug_assertions)]
        if let Some(held) = std::env::var_os("TADORU_TEST_HOLD_SWEEP") {
            let held = std::path::PathBuf::from(held);
            let mut said = held.clone().into_os_string();
            said.push(".held");
            if held.exists() {
                let _ = std::fs::write(&said, b"");
            }
            while held.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = std::fs::remove_file(&said);
        }
        let Some(sweeping) = passing.hold().await else {
            tracing::warn!("nothing will pass over the blocklist sources again");
            return;
        };
        // One snapshot for the whole sweep. A source and the numbers it is held to have to come
        // from the same revision: reading the sources here and the file's numbers again later
        // combined a source from one revision with a threshold from another. Found by review.
        let snapshot = live.snapshot();
        // The revision this pass is for, read before the pass rather than after it. Reading it
        // afterwards marked a revision that landed while the pass ran as one this had already
        // done, and its change then waited a day. Found by review. It is the revision of the
        // snapshot, whose generation each list file is read from.
        let running = snapshot.revision;
        let blocking = snapshot.blocking.clone();
        // How the fetches of the sweep leave this machine: the routes of the same revision, with
        // the password of now, which each hop reads again.
        let way = Way::new(snapshot.node.routes().clone(), password.clone())
            .with_rebinding(snapshot.server.rebinding().clone());
        drop(snapshot);
        let sources: Vec<Source> = blocking.sources().to_vec();
        // A deadline set after a list file that did not read stands for its revision alone, so
        // under another one the route no longer shows it, and the loop below reads the source.
        if due
            .values()
            .any(|next| next.unread_in.is_some_and(|unread| unread != running))
        {
            due.retain(|_, next| next.unread_in.is_none_or(|unread| unread == running));
            publish(&due);
        }
        if sources.is_empty() {
            tracing::debug!("no blocklist source is configured, so there is nothing to fetch");
        }

        // What the last pass over each source did, so a pass that fails keeps the time an earlier
        // one worked. Staleness is measured from that, and one failure would otherwise make every
        // source look as though it never worked.
        let state = roots.state.path.clone();
        let stored: record::Records =
            match tokio::task::spawn_blocking(move || store::attempts(&state)).await {
                Ok(records) => records,
                Err(error) => {
                    tracing::warn!(
                        reason = %ended(&error),
                        "reading the record of blocklist attempts did not finish"
                    );
                    record::Records::new()
                }
            };
        // What is on disk, with anything newer this process already knows kept. A write that failed
        // leaves the file behind what memory holds, and a version of this that took the file over
        // memory reported the older pass for as long as the write kept failing. Found by review.
        let mut records = reported.load().as_ref().clone();
        for (id, attempt) in stored {
            if records
                .get(&id)
                .is_none_or(|held| held.checked_at < attempt.checked_at)
            {
                records.insert(id, attempt);
            }
        }
        // The age of the content a source serves comes from the artifact that loaded rather than
        // from whatever the last pass recorded, for the sources this run served from disk. A pass
        // whose artifact write failed recorded a body that never reached the disk, so a restart
        // serves the older one and the record's number is about neither. Found by review. Only on
        // the first sweep: after that, every record in here was written by this run.
        if first_sweep {
            for (id, attempt) in &mut records {
                attempt.content_at = loaded.get(id).copied();
            }
            first_sweep = false;
        }
        // Published before the first pass of this run, so the health line and the gauges carry what
        // the run before it found rather than nothing until a source finishes. Found by review.
        reported.store(Arc::new(records.clone()));

        // One list under two names counts its names twice in every report an operator reads. It is
        // a mistake rather than a hazard, so it is a warning and the pass carries on.
        // The comparison is over the sources of one pass,
        // because that is when every checksum is fresh.
        let mut bodies = Bodies::new();
        let mut restart = false;
        for source in &sources {
            // A source that is not due yet is left alone. The comparison is against the clock now
            // rather than against the time this sweep started: an earlier source's fetch can take
            // longer than a later source's interval, and reading the old instant skipped that
            // later source for a whole round. Found by review.
            //
            // A deadline belongs to the settings it was set under. Where the URL or the compile
            // settings changed, the source is due now, because the old deadline was for the old
            // address. Waiting a day to fetch a URL somebody just fixed is the bug review found
            // here.
            let limits = blocking.limits_for(source);
            if let Some(deadline) = due.get(source.id())
                && deadline.at > tokio::time::Instant::now()
                && deadline.stands_for(source, limits)
                && deadline.unread_in.is_none_or(|unread| unread == running)
            {
                continue;
            }

            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            if let Some((id, entered, gate)) = sweep_waits_at.get()
                && id == source.id()
            {
                entered.add_permits(1);
                drop(gate.acquire().await);
            }

            // A revision that went in force during the sweep ends it here, before its next fetch,
            // and the sweep starts again under the new snapshot: its routes, its sources and its
            // numbers. The way of a sweep is that of one revision, and `pass_over` looks at the
            // revision once more at the admission of each fetch: the last look before the fetch
            // starts. A revision that goes in force after that look, and a fetch that started
            // before it, keep the routes of the old one for that fetch and its hops.
            // The
            // sources that this sweep did not reach are read by the next one.
            if live.revision() != running {
                restart = true;
                break;
            }

            // What this source is serving now, under the key this revision names. It is what the
            // continuity gate compares a new body against.
            let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
            let serving = held.load().get(&key).map(|set| set.rules.clone());
            let passed = pass_over(
                fetcher.as_ref(),
                &way,
                source,
                Revision {
                    manager,
                    number: running,
                },
                serving.as_ref(),
                limits,
                None,
                None,
            )
            .await;
            // A pass that a revision overtook at the admission of its fetch fetched nothing. The
            // source waits the delay of a retry, as one that did not arrive does, and is not read
            // again at once: revisions that keep coming would otherwise read its artifact again at
            // each one, and never let its download start.
            if matches!(
                &passed,
                Err(Unread {
                    why: NotTheFile::Overtaken { .. },
                    ..
                })
            ) {
                tracing::debug!(
                    source = source.id().as_str(),
                    "a revision went in force before the download of a list started, so it is \
                     read again after the delay of a retry"
                );
                due.insert(
                    source.id().clone(),
                    NextRead {
                        at: tokio::time::Instant::now() + next(RETRY),
                        inputs: source.inputs(),
                        origin: source.origin().clone(),
                        limits,
                        private: source.private(),
                        list_digest: source.list_digest(),
                        unread_in: None,
                    },
                );
                publish(&due);
                continue;
            }
            // A list file that did not read under a revision that no longer runs. The source keeps
            // no deadline, so the sweep of the revision that runs reads it again.
            let Some((outcome, mut compiled)) = kept(live, running, passed) else {
                tracing::debug!(
                    source = source.id().as_str(),
                    "a list file of a revision that no longer runs did not read, so it is read \
                     again under the one that runs"
                );
                // The deadline this removes is behind the clock, or no longer stands for the
                // source, so no route showed it. The publish keeps the map the same as `due`.
                due.remove(source.id());
                publish(&due);
                continue;
            };
            // When this source is next due, and how long that leaves before the next wake-up. A
            // source that did not arrive is tried again soon rather than tomorrow: the first pass
            // of a boot often runs before the network is up, and waiting a day for that is a
            // server that blocks nothing all day.
            // The half minute is for a host that did not answer, and for that only. A body that
            // arrived and was refused is a body the publisher has to change, and asking them for it
            // twice a minute for ever is a bill they pay for this server's opinion: a refused
            // source waits its ordinary interval, which is also what `min_refresh_minutes` is for.
            // The first version gave every failure the half minute, so a publisher shipping one
            // refused body could hold this server at 30-second requests. Found by review. A list
            // file that the revision lacks or holds damaged waits the interval too: the revision
            // does not change in half a minute.
            // A hop that the classifier refused is a rule of the configuration rather than a host
            // that is down, so it waits the interval too, and a change of `private` makes the
            // source due at once.
            let every = match matches!(outcome, Outcome::Unreachable(kind, _) if !lasting_kind(kind))
            {
                true => RETRY,
                false => interval_for(source, &blocking, declared_expiry(&outcome)),
            };
            let wait = next(every);
            due.insert(
                source.id().clone(),
                NextRead {
                    at: tokio::time::Instant::now() + wait,
                    inputs: source.inputs(),
                    origin: source.origin().clone(),
                    limits,
                    private: source.private(),
                    list_digest: source.list_digest(),
                    unread_in: matches!(outcome, Outcome::NoFile(_)).then_some(running),
                },
            );
            publish(&due);
            tracing::debug!(
                source = source.id().as_str(),
                minutes = every.as_secs() / 60,
                declared = ?declared_expiry(&outcome),
                "when this blocklist source is read again"
            );

            // Whether the configuration still names this source, with this fingerprint, this
            // address and these numbers, and the publish that follows from it. Both inside
            // `while_current`, so no revision lands between the answer and the store: one that did
            // made a set current under a revision that never asked for it, and the next pass over
            // that source was a day away. That is the serialization point the design asks for.
            //
            // A pass that started before a change publishes nothing, and it writes no record
            // either: a record saying a source was read is a record about the settings that read it.
            // Found by review of a check the publish had and the record did not.
            //
            // One source at a time becomes current, which is the swap this feature is named for:
            // until it happens, a request answers from the set that was there. Copying the map is
            // what lets a request read it without a lock.
            //
            // A pass that read a body, and a pass whose origin said the body here is current, both
            // publish. The second one publishes what is already on disk, which matters where the map
            // has no entry for this source yet. Found by review.
            let publishing = matches!(&outcome, Outcome::Read { .. } | Outcome::Unchanged { .. });
            // The map a publish replaced comes back out of the lock and is dropped after it. A
            // store drops the old pointer where it goes, and the last reference to a map of
            // compiled sets is tens of megabytes of free: work that has nothing to do with
            // publishing, done while a revision waits for the lock. Found by review.
            let (still_wanted, replaced) = live.while_current(|snapshot| {
                let wanted = names_as_read(snapshot, source, limits);
                let mut replaced = None;
                if wanted
                    && publishing
                    && let Some(compiled) = compiled.take()
                {
                    replaced = Some(held.swap(Arc::new(held.load().with(Arc::new(compiled)))));
                }
                (wanted, replaced)
            });
            drop(replaced);
            if !still_wanted {
                tracing::debug!(
                    source = source.id().as_str(),
                    "a source finished after the configuration moved on, so nothing was kept for it"
                );
                say(source, &outcome, warned);
                continue;
            }
            let duplicate_of = same_body(&mut bodies, source, &outcome);

            // One record per source per pass, whatever happened. It is what an operator reads when
            // a list stops working: when this server last asked, what happened, and which body it
            // refused.
            let attempt = attempt_of(
                source,
                &outcome,
                records.get(source.id()),
                every,
                duplicate_of,
            );
            metrics::counter!(
                blocklist::telemetry::PASSES,
                "source" => String::from(source.id().as_str()),
                "outcome" => attempt.state.label(),
            )
            .increment(1);
            records.insert(source.id().clone(), attempt);

            // Written as soon as this source is done rather than at the end of the sweep. The
            // content of a source becomes current the moment its pass finishes, so a crash later in
            // the sweep would otherwise leave new content beside a record of the pass before it, and
            // the success and the refused body it names would both be lost. The file is a few
            // hundred bytes per source. Found by review.
            //
            // Narrowed to the sources this revision names, the same way the content map is. A
            // record for a source nobody configured is a file somebody has to explain later.
            // Nothing here is disabled: this build has no switch for that, and the task that adds
            // one keeps a disabled source's files.
            records.retain(|id, _| sources.iter().any(|source| source.id() == id));
            // And in memory, for the health line and the gauges. Reading the file per request would
            // put a file read on an endpoint anybody can call.
            reported.store(Arc::new(records.clone()));
            let state = roots.state.path.clone();
            let writing = records.clone();
            let written =
                tokio::task::spawn_blocking(move || store::write_attempts(&state, &writing)).await;
            match written {
                Ok(Ok(())) => {}
                Ok(Err(problem)) => tracing::warn!(
                    reason = %problem,
                    "the record of blocklist attempts was not written"
                ),
                Err(error) => tracing::warn!(
                    reason = %ended(&error),
                    "writing the record of blocklist attempts did not finish"
                ),
            }

            say(source, &outcome, warned);
        }
        // Now that the pass is done, a set nobody asks for any more stops answering: a source
        // the configuration dropped, and a set compiled under settings a revision moved away
        // from.
        //
        // At the end rather than at the start. Narrowing first took the old set away before the
        // new one existed, so a request under the revision that named the old one found nothing
        // and forwarded a name it was told to block. Found by review.
        // Under the same lock as a publish, so a revision cannot land between reading which keys it
        // names and narrowing the map to them. One that did dropped the set of a source the new
        // revision names, and the next pass fetched it again.
        // The ids come out of the same closure, so the narrowing of the map and the list of what to
        // keep on disk are the same revision's answer.
        let (named, replaced): (Vec<blocklist::SourceId>, _) = live.while_current(|snapshot| {
            let replaced = held.swap(Arc::new(
                held.load().only(&keys(snapshot.blocking.sources())),
            ));
            let named = snapshot
                .blocking
                .sources()
                .iter()
                .map(|source| source.id().clone())
                .collect();
            (named, replaced)
        });
        // Outside the lock, for the same reason as the publish above: dropping the map this
        // replaced can free every set that left the configuration.
        drop(replaced);
        // What is on disk decides which files are left over, not what this process has seen. A
        // source removed while the server was stopped is in no pass's memory, and the first version
        // of this asked memory and left those files for ever. Found by running it.
        //
        // Which sources are named is read inside the deletion rather than before it. A revision can
        // land while this waits for a thread, and a list of names from before it can name a source
        // an operator just added back. What remains is the moment between reading the names and the
        // unlink, which the serialization point of the manual refresh task closes for every writer
        // at once. Found by review.
        let state = roots.state.path.clone();
        let reading = Arc::clone(live);
        let gone = tokio::task::spawn_blocking(move || {
            let snapshot = reading.snapshot();
            let keeping: Vec<blocklist::SourceId> = snapshot
                .blocking
                .sources()
                .iter()
                .map(|source| source.id().clone())
                .collect();
            drop(snapshot);
            store::forget_unnamed(&state, &keeping)
        })
        .await;
        match gone {
            Ok(gone) => {
                for id in gone {
                    tracing::info!(
                        source = id.as_str(),
                        "a blocklist source left the configuration, so its files went with it"
                    );
                    due.remove(&id);
                }
            }
            Err(error) => tracing::warn!(
                reason = %ended(&error),
                "deleting the files of sources that left did not finish"
            ),
        }
        due.retain(|id, _| named.contains(id));
        publish(&due);
        // Here, beside the deadlines, so a source that left is forgotten also in a sweep where no
        // source was due.
        warned.retain(&named);

        // The record of a source that left goes with its files. Narrowing happens inside the loop
        // as well, beside each write, and a sweep where no source was due never enters that loop.
        // So a source removed while nothing else was due would keep its record until the next
        // source came due.
        if records.keys().any(|id| !named.contains(id)) {
            records.retain(|id, _| named.contains(id));
            reported.store(Arc::new(records.clone()));
            let state = roots.state.path.clone();
            let writing = records.clone();
            let written =
                tokio::task::spawn_blocking(move || store::write_attempts(&state, &writing)).await;
            if let Ok(Err(problem)) = written {
                tracing::warn!(
                    reason = %problem,
                    "the record of blocklist attempts was not written"
                );
            }
        }

        ran_for = running.max(ran_for);

        // The sweep is over, so a refresh somebody asks for can have the pass. Before the sleep
        // rather than after it: the wait is not a pass.
        drop(sweeping);
        if restart {
            continue;
        }

        // How long until the first source is due. From the deadlines themselves rather than from a
        // number this sweep carried, so the work the sweep did comes off the wait: a 70-minute pass
        // over a source read hourly used to start again 130 minutes later. Found by review.
        //
        // No jitter here. Every deadline already carries its own, and jittering the sleep as well
        // added a second helping of up to a tenth. A configuration with no source at all has no
        // deadline to wait for, and a revision wakes this task anyway, so it waits the whole day.
        let now = tokio::time::Instant::now();
        let waiting = due
            .values()
            .map(|deadline| deadline.at.saturating_duration_since(now))
            .min()
            .unwrap_or(INTERVAL);

        // Whichever comes first: the interval, or a revision this has not read yet. The
        // channel can skip values, so the revision number is what decides rather than the
        // wake-up itself.
        loop {
            let waited = tokio::select! {
                _ = tokio::time::sleep(waiting) => break,
                changed = changed.changed() => changed,
            };
            if waited.is_err() {
                // The sender is gone, which means the server is stopping.
                return;
            }
            if live.revision() > ran_for {
                break;
            }
        }
    }
}

/// The source that held this body earlier in the run, where one did, with a warning about it.
///
/// Every pass that knows what body this source holds counts, whether it read one or was told the one
/// on disk is current. Only a pass that read something counted before, and a pair of stable
/// duplicates never reads anything. Found by review.
fn same_body(
    bodies: &mut Bodies,
    source: &Source,
    outcome: &Outcome,
) -> Option<blocklist::SourceId> {
    let body = match outcome {
        Outcome::Read { body, .. } => *body,
        Outcome::Unchanged { body, .. } => (*body)?,
        Outcome::Refused { .. }
        | Outcome::Unreachable(..)
        | Outcome::NoFile(_)
        | Outcome::Failed(_) => return None,
    };
    match bodies.get(&body) {
        Some(first) => {
            tracing::warn!(
                source = source.id().as_str(),
                same_as = first.as_str(),
                checksum = %body,
                "two blocklist sources hold the same body, so their names are counted twice"
            );
            Some(first.clone())
        }
        None => {
            bodies.insert(body, source.id().clone());
            None
        }
    }
}

/// The record of one pass, from what the pass did and what the record before it said.
///
/// Here rather than inside the sweep, because a refresh somebody asked for writes the same record
/// (`Refresher::one`). Two places building an `Attempt` from an `Outcome` is two places to forget a
/// field.
fn attempt_of(
    source: &Source,
    outcome: &Outcome,
    before: Option<&record::Attempt>,
    every: Duration,
    duplicate_of: Option<blocklist::SourceId>,
) -> record::Attempt {
    let now = unix_time();
    let mut attempt = match outcome {
        Outcome::Read { asked, .. } => {
            // A body compiled again out of the one on disk is not a check of the source. Nothing was
            // asked of it, so a host that has been down for a week would otherwise read as fresh
            // after a change to this build. Found by review.
            let state = match asked {
                true => record::State::Read,
                false => record::State::Recompiled,
            };
            record::Attempt::worked(source.id().clone(), state, now)
        }
        Outcome::Unchanged { .. } => {
            record::Attempt::worked(source.id().clone(), record::State::Unchanged, now)
        }
        Outcome::Refused { why, body, .. } => {
            record::Attempt::refused(source.id().clone(), now, why.clone(), *body)
        }
        Outcome::Unreachable(kind, why) => {
            let mut attempt = record::Attempt::unreachable(source.id().clone(), now, why.clone());
            attempt.unreached = Some(*kind);
            attempt
        }
        Outcome::NoFile(why) => {
            let mut attempt = record::Attempt::unreachable(source.id().clone(), now, why.clone());
            attempt.unreached = Some(Unreached::File);
            attempt
        }
        Outcome::Failed(why) => {
            let mut attempt = record::Attempt::gave_up(
                source.id().clone(),
                now,
                record::State::Failed,
                why.clone(),
            );
            attempt.unreached = Some(Unreached::Defect);
            attempt
        }
    }
    .after(before);
    attempt.duplicate_of = duplicate_of;
    // What the publisher asked for beside what this server does about it, so the number an operator
    // reads is both.
    attempt.declared_expiry = declared_expiry(outcome);
    attempt.interval_minutes = u32::try_from(every.as_secs() / 60)
        .ok()
        .filter(|every| *every > 0);
    // Which settings and which address this pass was under. A reader comparing them with what the
    // source names now can tell a record about this configuration from one about the configuration
    // before it. Found by review.
    attempt.inputs = Some(source.inputs());
    attempt.origin = Some(named_origin(source));
    // And how old the body it serves is, which is a different question from when a pass last worked.
    // A pass that read nothing keeps what `after` carried forward, because the body it serves is
    // still the body it had.
    attempt.content_at = match outcome {
        Outcome::Read { fetched, .. } => Some(*fetched),
        Outcome::Unchanged { fetched, .. } => (*fetched).or(attempt.content_at),
        Outcome::Refused { .. }
        | Outcome::Unreachable(..)
        | Outcome::NoFile(_)
        | Outcome::Failed(_) => attempt.content_at,
    };
    if let Outcome::Read { stored, .. } = outcome {
        attempt.stored = *stored;
    }
    attempt
}

/// Where a source reads from, as the record and the artifact both write it.
fn named_origin(source: &Source) -> String {
    match source.origin() {
        Origin::Url(url) => url.clone(),
        Origin::Path(path) => path.to_string_lossy().into_owned(),
    }
}

/// The keys a list of sources answers to.
fn keys(sources: &[Source]) -> Vec<blocklist::SourceKey> {
    sources
        .iter()
        .map(|source| blocklist::SourceKey::new(source.id().clone(), source.inputs()))
        .collect()
}

/// The revision whose generation a pass reads a list file from: the revision of the snapshot that
/// named the source, among the generations of `manager`.
#[derive(Clone, Copy)]
pub(crate) struct Revision<'a> {
    pub(crate) manager: &'a Arc<config::ConfigManager>,
    pub(crate) number: u64,
}

/// A list file of the revision of a pass that did not read, with why: an error of
/// [`config::ConfigManager::file_of`]. The prune of an old generation gives one as well as a
/// damaged file, so what it means depends on whether the revision still runs ([`kept`]).
///
/// `lasting` says whether the error is a fact of the generation, which stays until a revision or a
/// restore changes it: bytes other than the recorded ones, a file the manifest does not name, a
/// revision with no record, a file past its bound, a link. A busy store, an error of the system
/// such as too many open files, and a read that did not finish are not, and a pass tries them again
/// in half a minute.
#[derive(Debug)]
pub(crate) struct Unread {
    why: NotTheFile,
    lasting: bool,
}

/// Whether `error` of [`config::ConfigManager::file_of`] is a fact of the generation (see
/// [`Unread`]). Each such refusal is a `ConfigError` with a setting, and an error of the system is
/// one with none. A file that changed while it was read is one with a setting too, and it says that
/// the next pass reads it again, so it is not lasting.
fn lasting(error: &config::CommandError) -> bool {
    match error {
        config::CommandError::Invalid(error) => {
            error.setting.is_some() && !error.problem.starts_with("changed while it was read")
        }
        _ => false,
    }
}

/// What a pass keeps of `passed` under `revision`. A list file that did not read under a revision
/// that still runs is [`Outcome::NoFile`] where the error is lasting, and is tried again at the
/// interval of the source, and is [`Outcome::Unreachable`] otherwise, tried
/// again in half a minute. Under a
/// revision that no longer runs the generation can be one that a prune deleted, so the pass keeps
/// nothing: `None`, with no publish, no record and no deadline.
/// The guard of a publish alone does not see this, because the digest of the source can stay the
/// same across the prune.
fn kept(
    live: &Live,
    revision: u64,
    passed: Result<(Outcome, Option<Compiled>), Unread>,
) -> Option<(Outcome, Option<Compiled>)> {
    match passed {
        Ok(passed) => Some(passed),
        Err(Unread { why, lasting }) if live.revision() == revision => match lasting {
            true => Some((Outcome::NoFile(why.to_string()), None)),
            false => Some((Outcome::Unreachable(Unreached::File, why.to_string()), None)),
        },
        Err(Unread { .. }) => None,
    }
}

/// Whether `snapshot` still names `source` as its pass read it: the same id, fingerprint and
/// place, and the same numbers and list file. One rule for both guards of a publish, the sweep's and
/// that of a refresh somebody asks for.
///
/// The numbers, because a pass that gated a body against the numbers of an older revision publishes
/// content this one may refuse. Found by review. The list file, because a pass can read file A
/// under one revision while the next brings file B. Such a pass publishes
/// nothing and writes no record, and the set of A serves until B is compiled: the digest is not in
/// the fingerprint.
fn names_as_read(snapshot: &config::Snapshot, source: &Source, limits: gate::Limits) -> bool {
    snapshot.blocking.sources().iter().any(|named| {
        named.id() == source.id()
            && named.inputs() == source.inputs()
            && named.origin() == source.origin()
            && named.private() == source.private()
            && snapshot.blocking.limits_for(named) == limits
            && named.list_digest() == source.list_digest()
    })
}

/// One source: get its body, read it, and say what it held.
///
/// The fetcher is optional because a machine whose certificate store gave nothing usable can
/// still read a list file of its own configuration. Gating both on TLS made a local list depend on
/// something it never touches. Found by review.
///
/// A list file is read from the generation of `revision`, never from the checkout, so the bytes are
/// the bytes of the revision whatever the projection did. `Err` where that read
/// fails, which only the caller can judge ([`kept`]).
///
/// `way` is how a fetch leaves this machine: each hop takes its route of it.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn pass_over(
    fetcher: Option<&Fetcher>,
    way: &Way,
    source: &Source,
    revision: Revision<'_>,
    serving: Option<&Rules>,
    limits: gate::Limits,
    accepting: Option<blocklist::Checksum>,
    staged: Option<&mut Option<store::Prepared>>,
) -> Result<(Outcome, Option<Compiled>), Unread> {
    let roots = revision.manager.roots();
    // What this source has on disk. Reading it is a file of tens of megabytes and a hash over it,
    // so it happens on a blocking thread rather than on the runtime's own.
    let state = roots.state.path.clone();
    let want = source.id().clone();
    let held = match tokio::task::spawn_blocking(move || store::held(&state, &want)).await {
        Ok(Ok(held)) => Some(held),
        Ok(Err(missing)) => {
            if missing.worth_saying() {
                tracing::warn!(
                    source = source.id().as_str(),
                    reason = %missing,
                    "a blocklist source's stored content was not used"
                );
            }
            None
        }
        Err(error) => {
            tracing::warn!(
                source = source.id().as_str(),
                reason = %ended(&error),
                "reading a blocklist source from disk did not finish"
            );
            None
        }
    };

    // A record is only worth its validators where the URL it came from is the URL now
    // configured. A validator belongs to a resource, and sending one to a different address asks
    // whether that address holds a body it has never seen.
    let named = match source.origin() {
        Origin::Url(url) => url.clone(),
        Origin::Path(path) => path.to_string_lossy().into_owned(),
    };
    let same_place = held
        .as_ref()
        .is_some_and(|held| held.artifact.record.url == named);
    let compiled_now = held
        .as_ref()
        .is_some_and(|held| held.artifact.inputs == source.inputs());

    // A body on disk that was compiled under other settings is work to do here, and no request at
    // all: the bytes are the bytes, and what changed is this build's reader. A URL source only,
    // because reading a local file again is cheap and it can have changed.
    //
    // This has to happen before the fetch rather than after a 304, which is how the first version
    // had it. With another fingerprint the validators are not sent, so no 304 comes back, so that
    // branch was unreachable and every reader change fetched every source again. Found by review.
    //
    // Nothing here for a pass that is accepting a body: what an operator accepted is a body this
    // server refused, so it was never written to disk. The body on disk is a different one, and
    // publishing it would answer a question nobody asked.
    let stored = match (source.origin(), &held, accepting) {
        (Origin::Url(_), Some(held), None) if !compiled_now && same_place => held.body.clone(),
        _ => None,
    };
    if let Some(body) = stored {
        // No baseline for the continuity gate: the set on disk was compiled under other settings,
        // so its rules are not comparable with the ones this body is about to become.
        let (outcome, compiled, _) = read_and_publish(
            source,
            roots,
            Arrived::Stored {
                bytes: body,
                record: held.map(|held| held.artifact.record).unwrap_or_default(),
            },
            named,
            None,
            limits,
            None,
            false,
        )
        .await;
        return Ok((outcome, compiled));
    }

    // No validators for a pass that is accepting a body either. A 304 answers "the body you have is
    // current", and the body this pass is for is one this server does not have.
    let validators = held
        .as_ref()
        .filter(|_| compiled_now && same_place && accepting.is_none())
        .map(|held| &held.artifact.record);

    // What the continuity gate compares against, which is the set this source is **serving**. The
    // caller looks it up under this revision's own key, so it was compiled under these settings: a
    // set built under other rules would read as every rule changed, and an operator who flipped
    // `subtree` would have every source refused.
    //
    // What is on disk is the fallback rather than the first choice. A write that failed leaves an
    // older artifact there while the newer set serves, and comparing against the older one lets two
    // bodies in a row each keep half of it while sharing nothing with each other. Found by review.
    let baseline = serving.cloned().or_else(|| {
        held.as_ref()
            .filter(|_| compiled_now)
            .map(|held| held.artifact.rules.clone())
    });

    let fetched = match source.origin() {
        Origin::Url(url) => {
            let Some(fetcher) = fetcher else {
                return Ok((
                    Outcome::Unreachable(
                        Unreached::Defect,
                        String::from(
                            "this machine has no certificate store this build can use, so nothing \
                             is fetched over https",
                        ),
                    ),
                    None,
                ));
            };
            let asking = Asking {
                url: url.clone(),
                etag: validators.and_then(|record| record.etag.clone()),
                modified: validators.and_then(|record| record.modified.clone()),
                limit: limits.bytes,
                timeout: FETCH_TIMEOUT,
                private: source.private(),
            };
            #[cfg(test)]
            tests::after_the_artifact(source.id());
            // The admission of the fetch, after the read of the artifact, which can take a while:
            // the last look at the revision before the fetch starts. A revision that went in force
            // meanwhile can carry other routes, so the pass fetches nothing under the way of its
            // own revision, and the caller reads the source again later (reviews PW-Z-002 and
            // PW-V-002). One that goes in force after this look is not seen by this fetch.
            // A pass with no `Live`, as with the server stopped, has one revision only.
            if revision
                .manager
                .live()
                .is_some_and(|live| live.revision() != revision.number)
            {
                return Err(Unread {
                    why: NotTheFile::Overtaken {
                        revision: revision.number,
                    },
                    lasting: false,
                });
            }
            match fetcher.fetch(&asking, way).await {
                Ok(Fetched::Body {
                    bytes,
                    etag,
                    modified,
                    from,
                }) => Arrived::Body {
                    bytes,
                    etag,
                    modified,
                    from,
                },
                // The body on disk is current, and the validators were only sent where the set
                // beside it was compiled under these settings. So there is nothing to read.
                //
                // The set comes back anyway rather than nothing. A source whose artifact loaded
                // and whose entry is not in the map, because it was re-added or because a load
                // failed once, would otherwise stay empty for as long as the origin keeps saying
                // 304. Found by review.
                Ok(Fetched::NotModified) => {
                    let body = held.as_ref().map(|held| held.artifact.record.body);
                    let expires = held.as_ref().and_then(|held| held.artifact.record.expires);
                    // When the body arrived, which is not now: the origin said the copy here is
                    // current, so its age is the age it had.
                    let fetched = held.as_ref().map(|held| held.artifact.record.fetched);
                    let counts = held.as_ref().map(|held| held.artifact.counts);
                    let declared = held.as_ref().and_then(|held| held.artifact.record.declared);
                    let compiled = held.map(|held| held.artifact.compiled(source.scope()));
                    // The numbers this configuration holds a source to, against what is on disk. A
                    // 304 publishes the artifact rather than a body, so without this a limit an
                    // operator lowered would never reach a source whose origin keeps saying "your
                    // copy is current". Found by review.
                    if let (Some(counts), Some(compiled)) = (counts, compiled.as_ref())
                        && let Err(why) = gate::admissible_stored(
                            &counts,
                            compiled,
                            source.action(),
                            declared,
                            &limits,
                        )
                    {
                        return Ok((Outcome::Refused { why, body, expires }, None));
                    }
                    return Ok((
                        Outcome::Unchanged {
                            body,
                            expires,
                            fetched,
                        },
                        compiled,
                    ));
                }
                Err(Problem::TooLarge { bytes, limit }) => {
                    return Ok((
                        // No checksum: the read stopped at the limit, so this server never held
                        // the whole body to hash.
                        Outcome::Refused {
                            why: gate::Refusal::TooLargeToRead { read: bytes, limit },
                            body: None,
                            // No header either: the read stopped at the limit.
                            expires: None,
                        },
                        None,
                    ));
                }
                Err(Problem::Unreachable(kind, said)) => {
                    return Ok((Outcome::Unreachable(kind, said), None));
                }
            }
        }
        Origin::Path(written) => {
            // The file of the revision, held to its manifest, on a blocking thread: up to 16 MiB of
            // a read and a hash. The read stops at the bound of the file, 16 MiB under
            // `blocklists/` and 4 MiB elsewhere.
            let path = source.list_path().unwrap_or_else(|| written.clone());
            let (manager, number) = (Arc::clone(revision.manager), revision.number);
            let at = path.clone();
            match tokio::task::spawn_blocking(move || manager.file_of(number, &at)).await {
                Ok(Ok(Some(bytes))) => {
                    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                    // A file larger than the source may be is refused rather than reported as one
                    // that could not be reached. The whole file was read, so its size is known
                    // exactly: `TooLarge`, not the answer of a read that stopped.
                    if size > limits.bytes {
                        return Ok((
                            Outcome::Refused {
                                why: gate::Refusal::TooLarge {
                                    bytes: size,
                                    limit: limits.bytes,
                                },
                                body: None,
                                expires: None,
                            },
                            None,
                        ));
                    }
                    Arrived::File { bytes }
                }
                // Tried again at the interval of the source: the revision does not change, so the
                // file is not there half a minute later either.
                Ok(Ok(None)) => {
                    let absent = NotTheFile::Absent {
                        revision: number,
                        path,
                    };
                    return Ok((Outcome::NoFile(absent.to_string()), None));
                }
                Ok(Err(error)) => {
                    return Err(Unread {
                        lasting: lasting(&error),
                        why: NotTheFile::Unreadable {
                            revision: number,
                            path,
                            why: error.to_string(),
                        },
                    });
                }
                Err(error) => {
                    return Err(Unread {
                        lasting: false,
                        why: NotTheFile::Unreadable {
                            revision: number,
                            path,
                            why: format!("the read did not finish: {}", ended(&error)),
                        },
                    });
                }
            }
        }
    };

    let (outcome, compiled, prepared) = read_and_publish(
        source,
        roots,
        fetched,
        named,
        baseline,
        limits,
        accepting,
        staged.is_some(),
    )
    .await;
    if let Some(slot) = staged {
        *slot = prepared;
    }
    Ok((outcome, compiled))
}
///
/// A file in the config root differs from a published list in one number: the floor. Three names
/// somebody typed are three names they meant, and a published body of three names is a body that
/// arrived broken.
/// Read a body, gate it, compile it, and write the pair.
///
/// The second half of a pass, and its own function because two doors reach it: a body that
/// arrived, and a body already on disk that this build has to compile again. With `staged`, the
/// pair is prepared into it and not named, for a caller that names it under its own condition.
#[allow(clippy::too_many_arguments)]
async fn read_and_publish(
    source: &Source,
    roots: &Roots,
    arrived: Arrived,
    named: String,
    current: Option<Rules>,
    limits: gate::Limits,
    accepting: Option<blocklist::Checksum>,
    stage: bool,
) -> (Outcome, Option<Compiled>, Option<store::Prepared>) {
    // Whether this pass asked the source for these bytes. A stored body is one this server already
    // had, so nothing was asked and the record says so.
    let asked = !matches!(arrived, Arrived::Stored { .. });
    // The bytes to read, and what the record beside them will say. A stored body keeps the record
    // it already had: it is the same body, and its validators still belong to it.
    let (body, mut record) = match arrived {
        Arrived::Body {
            bytes,
            etag,
            modified,
            from,
        } => {
            let record = artifact::Record {
                url: from,
                etag,
                modified,
                // The body is stored as this server read it, which is decoded. A later build that
                // keeps the transferred bytes writes what they were encoded with here.
                encoding: None,
                local: None,
                fetched: unix_time(),
                body: blocklist::Checksum::new(*blake3::hash(&bytes).as_bytes()),
                ..artifact::Record::default()
            };
            (bytes, record)
        }
        // No size and time of the file: the revision says which file this is, and the checksum of
        // the body says which bytes.
        Arrived::File { bytes } => {
            let record = artifact::Record {
                url: named.clone(),
                fetched: unix_time(),
                body: blocklist::Checksum::new(*blake3::hash(&bytes).as_bytes()),
                ..artifact::Record::default()
            };
            (bytes, record)
        }
        Arrived::Stored { bytes, record } => (bytes, record),
    };

    // The read and the compile are on a blocking thread. Two million names is a sort that
    // takes seconds, and this runs beside the query path.
    //
    // The cheap gate is inside, between the read and the sort. That is the order
    // `02-atomic-list-compilation.md` sets, and the reason is that an HTML error page must not
    // reach a sort. Running it after `finish` paid for the compile of every body that was
    // never going to be used. Found by review.
    // What the publisher says about their own file. It goes in the record an operator reads, and
    // the count is a gate.
    let declared = blocklist::header::read(&body);
    record.declared = declared.declared;
    record.expires = declared.expires;
    record.title = declared.title.clone();
    record.listver = declared.version.clone();

    // The body's own checksum, before any gate can refuse it. It is what says two sources hold one
    // list, and it is the body a refusal names so the same one is recognized next time. The declared
    // expiry travels the same way, because it decides when this source is read again.
    let checksum = record.body;
    let declared_for = record.expires;

    // An accept names one body, by the checksum the record carries. A publisher who changed their
    // file between the operator reading that number and this fetch gets the ordinary gates instead:
    // what was accepted was that body, not that address. Held here rather than after the compile,
    // because there is nothing to compile for.
    if let Some(asked) = accepting
        && asked != checksum
    {
        return (
            Outcome::Refused {
                why: gate::Refusal::Changed {
                    asked,
                    arrived: checksum,
                },
                body: Some(checksum),
                expires: declared_for,
            },
            None,
            None,
        );
    }
    // And the gates an operator answered are not asked again. The two byte limits stay: they are
    // what this machine can hold and read back (`blocklist::gate::Limits::accepted`).
    let limits = match accepting {
        Some(_) => limits.accepted(),
        None => limits,
    };

    let reading = source.reading();
    // One copy of the bytes, read on one thread and written on another. A blocklist body is
    // megabytes, so cloning it to hand to the writer is a copy nobody needs.
    let body = Arc::new(body);
    let reading_body = Arc::clone(&body);
    let size = u64::try_from(body.len()).unwrap_or(u64::MAX);
    let read = tokio::task::spawn_blocking(move || {
        let mut compiler = Compiler::new(reading);
        compiler.read_body(&reading_body)?;
        // The cheap gates, on the counts, before the sort.
        if let Err(why) = gate::readable(&compiler.counts(), size, &limits) {
            return Ok(Err(why));
        }
        let (rules, counts) = compiler.finish();
        Ok::<_, blocklist::BlocklistError>(Ok((rules, counts)))
    })
    .await;

    let (rules, counts) = match read {
        Ok(Ok(Ok(read))) => read,
        Ok(Ok(Err(why))) => {
            return (
                Outcome::Refused {
                    why,
                    body: Some(checksum),
                    expires: declared_for,
                },
                None,
                None,
            );
        }
        // A set that outgrew what a `u32` addresses. A gate refuses a source long before this, so
        // it is the same answer said the way the type can.
        Ok(Err(error)) => {
            return (
                Outcome::Failed(format!("this build could not compile the body: {error}")),
                None,
                None,
            );
        }
        // A panic in the reader is a defect in this build, not a source that could not be
        // reached. Saying so is what makes it findable. Found by review.
        Err(error) => {
            return (
                Outcome::Failed(format!(
                    "this build could not read the body: {}",
                    ended(&error)
                )),
                None,
                None,
            );
        }
    };

    let compiled = Compiled {
        id: source.id().clone(),
        rules,
        scope: source.scope(),
        counts,
        // The settings this set was compiled under, so a request can tell whether it is the
        // set its own revision asked for.
        inputs: source.inputs(),
    };
    // The breakdown of what the reader did not read, so a report after a restart says the same
    // shapes as a report before it. A version of this wrote zeros, and the numbers lived only until
    // the next start. Found by review.
    record.unread = counts.unread;

    // The gates that need the compiled set, and the two that need what this source is serving
    // now: how many of its rules the new body still holds, and how far below the publisher's own
    // count it reads. A refused body changes nothing, so the source keeps what it had.
    if let Err(why) = gate::admissible(
        &counts,
        &compiled,
        source.action(),
        current.as_ref(),
        record.declared,
        size,
        &limits,
    ) {
        return (
            Outcome::Refused {
                why,
                body: Some(checksum),
                expires: declared_for,
            },
            None,
            None,
        );
    }

    // The body first and the artifact second, both durable, and only after the gates passed. The
    // artifact is the commit point, so a crash between them leaves the old artifact serving.
    //
    // A write that fails does not stop the set becoming current in memory. Review argued the
    // other way: that returning the error and then publishing anyway contradicts the reason for
    // returning it. What the error is for is the record and the log, not the decision. A full disk
    // is not a reason to stop blocking what this pass just read and gated, and the cost of
    // publishing anyway is one fetch at the next start, because nothing usable is on disk. The
    // memory and the disk disagree until then, and the warning below is what says so.
    let state = roots.state.path.clone();
    let stored = compiled.clone();
    // When this body arrived, kept before the record moves into the writer. It is what a report
    // says about the age of the content, beside when a pass last worked.
    let fetched = record.fetched;
    // A pass that its caller may still not keep prepares the pair, and the caller names it under its
    // condition. Every other pass writes it now.
    let written = tokio::task::spawn_blocking(move || match stage {
        true => store::prepare(&state, &stored, &record, &body).map(Some),
        false => store::publish(&state, &stored, &record, &body).map(|_| None),
    })
    .await;
    let mut prepared = None;
    let kept = match written {
        Ok(Ok(staged)) => {
            prepared = staged;
            true
        }
        Ok(Err(problem)) => {
            tracing::warn!(
                source = source.id().as_str(),
                reason = %problem,
                "a blocklist source was read and not written to disk, so the next start fetches \
                 it again"
            );
            false
        }
        Err(error) => {
            tracing::warn!(
                source = source.id().as_str(),
                reason = %ended(&error),
                "writing a blocklist source to disk did not finish"
            );
            false
        }
    };

    (
        Outcome::Read {
            counts,
            body: checksum,
            asked,
            stored: kept,
            expires: declared_for,
            fetched,
        },
        Some(compiled),
        prepared,
    )
}

/// Seconds since the epoch, for the record of when a body was read.
///
/// A clock before 1970 gives zero rather than a panic. A wrong time in a record is better than a
/// refresh task that stops.
fn unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// One file of the checkout, read from inside the config root, for the offline status, which
/// compares the checkout with the revision ([`RevisionFiles::edit_waits`]). A pass reads a list
/// file from the generation instead.
///
/// A symbolic link can arrive in the checkout at any time. So this
/// opens every step as it reads, rather than trusting an earlier check.
///
/// One component at a time, each with `O_NOFOLLOW`, and each relative to the directory the last
/// step opened. That is what closes the race a check-then-open cannot: below the config root, no
/// step of the path is resolved twice, so there is no moment between a check and an open for a
/// link to arrive in. The version before this one looked at each step with `lstat` and then
/// opened the whole path, which a directory swapped in the meantime got past: the `lstat` and the
/// open both resolved through the new link, so they agreed with each other. Review found that,
/// and `openat` is what the design asked for.
///
/// Three limits, stated because a reader deserves them as well as the guard.
///
/// The config root's own path is resolved once per pass, and `O_NOFOLLOW` covers its last step
/// only. Somebody who can replace a directory **above** the root can point the whole walk
/// somewhere else. That is the operator's own directory tree, such as `/etc`, rather than
/// anything this server manages. Review found the claim of "no window" was too wide.
///
/// A **hard** link inside the root to a file outside it reads that file, because a hard link is
/// the file under a second name and no walk can tell.
///
/// A mount that replaces a directory under the root points the walk at whatever was mounted.
/// That usually needs root, and on Linux a user namespace or a FUSE mount can do it without.
fn read_source(
    root: &std::path::Path,
    inside: &std::path::Path,
    limit: u64,
) -> Result<Vec<u8>, Problem> {
    let file = open_inside(root, inside)?;
    read_open(file, root.join(inside).as_path(), limit)
}

/// The file this path names, opened without following a link at any step.
#[cfg(unix)]
fn open_inside(root: &std::path::Path, inside: &std::path::Path) -> Result<std::fs::File, Problem> {
    use rustix::fs::{Mode, OFlags};

    let refused = |what: &std::path::Path, why: &str| {
        Problem::Unreachable(Unreached::File, format!("{}: {why}", what.display()))
    };

    // A directory, and not one reached through a link. Every step below is relative to this.
    let mut open = rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| refused(root, &format!("the config root does not open: {error}")))?;

    let mut walked = root.to_path_buf();
    let mut steps = inside.components().peekable();
    if steps.peek().is_none() {
        return Err(refused(inside, "is not a file inside the config root"));
    }
    while let Some(step) = steps.next() {
        // Only a plain name, and `.`, which means the directory this already holds. `..`, a
        // leading `/` and a Windows prefix are refused by `config` when the revision is made,
        // and refused again here, because this function is the boundary rather than a helper
        // that trusts one. `config` accepts `.`, so refusing it here made `path = "./ours.txt"`
        // a revision that commits and never loads. Found by review.
        let name = match step {
            std::path::Component::Normal(name) => name,
            std::path::Component::CurDir => continue,
            _ => {
                return Err(refused(
                    inside,
                    "holds a step that is not a name, and a source is a file inside the config \
                     root",
                ));
            }
        };
        walked.push(name);

        let last = steps.peek().is_none();
        let flags = match last {
            // `NONBLOCK`, so a named pipe answers at once instead of waiting for a writer that
            // never comes. What it is gets checked below.
            true => OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            false => OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        };
        open = rustix::fs::openat(&open, name, flags, Mode::empty()).map_err(|error| {
            // What a refused step was is a question for the message and for nothing else. Linux
            // gives `ELOOP` for a link that `O_NOFOLLOW` would not follow, and Apple gives
            // `ENOTDIR` for a link where a directory was asked for. Neither says which, so this
            // looks at the step to name it. The open already failed, so looking now decides
            // nothing and reads nothing: under a change arriving in this moment the message can
            // name the wrong one of the two, and the refusal stands either way. Found by a test
            // that ran on both, and by review of what the second look can see.
            match error {
                rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR
                    if std::fs::symlink_metadata(&walked)
                        .is_ok_and(|found| found.file_type().is_symlink()) =>
                {
                    refused(
                        &walked,
                        "is a symbolic link, and a source file is a file inside the config root",
                    )
                }
                rustix::io::Errno::NOTDIR => refused(
                    &walked,
                    "is not a directory, and every step of a source's path is one",
                ),
                other => refused(&walked, &format!("does not read: {other}")),
            }
        })?;
    }

    let file = std::fs::File::from(open);
    let found = file
        .metadata()
        .map_err(|error| refused(&walked, &format!("does not read: {error}")))?;
    if !found.is_file() {
        return Err(refused(&walked, "is not a regular file"));
    }
    Ok(file)
}

/// The same, on a platform without `openat`.
///
/// Every step is looked at without following it, and then the whole path is opened. That leaves
/// the race the version above closes. This server is built for Unix, and this is here so the
/// crate compiles rather than as a second supported way to run.
#[cfg(not(unix))]
fn open_inside(root: &std::path::Path, inside: &std::path::Path) -> Result<std::fs::File, Problem> {
    let mut walked = root.to_path_buf();
    for part in inside.components() {
        let std::path::Component::Normal(name) = part else {
            return Err(Problem::Unreachable(
                Unreached::File,
                format!("{} holds a step that is not a name", inside.display()),
            ));
        };
        walked.push(name);
        let found = std::fs::symlink_metadata(&walked).map_err(|error| {
            Problem::Unreachable(
                Unreached::File,
                format!("{} does not read: {error}", walked.display()),
            )
        })?;
        if found.file_type().is_symlink() {
            return Err(Problem::Unreachable(
                Unreached::File,
                format!(
                    "{} is a symbolic link, and a source file is a file inside the config root",
                    walked.display()
                ),
            ));
        }
    }
    let file = std::fs::File::open(&walked).map_err(|error| {
        Problem::Unreachable(
            Unreached::File,
            format!("{} does not read: {error}", walked.display()),
        )
    })?;
    match file.metadata().map(|found| found.is_file()) {
        Ok(true) => Ok(file),
        _ => Err(Problem::Unreachable(
            Unreached::File,
            format!("{} is not a regular file", walked.display()),
        )),
    }
}

/// One open file, read with the bound a fetch has.
fn read_open(file: std::fs::File, path: &std::path::Path, limit: u64) -> Result<Vec<u8>, Problem> {
    use std::io::Read as _;

    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| {
            Problem::Unreachable(
                Unreached::File,
                format!("{} does not read: {error}", path.display()),
            )
        })?;
    if bytes.len() as u64 > limit {
        return Err(Problem::TooLarge {
            bytes: bytes.len() as u64,
            limit,
        });
    }
    Ok(bytes)
}

/// Nothing to compare on a platform without inodes, so the check above stands on its own.
#[cfg(not(unix))]
fn same_file(
    _named: &std::fs::Metadata,
    _opened: &std::fs::Metadata,
    _path: &std::path::Path,
) -> Result<(), Problem> {
    Ok(())
}

/// How long until the next pass, with jitter.
///
/// The jitter is a tenth of the wait at most, so a short retry stays short.
fn next(waiting: Duration) -> Duration {
    let most = waiting.as_secs() / u64::from(JITTER);
    let spread = match most {
        0 => 0,
        most => {
            // The clock is the source of the jitter. Nothing here needs an unpredictable
            // number: what it has to avoid is every server asking at the same second.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|since| since.as_nanos())
                .unwrap_or_default();
            u64::try_from(now % u128::from(most)).unwrap_or_default()
        }
    };
    waiting.saturating_add(Duration::from_secs(spread))
}

/// A task of this crate that ended without its result, by its id and how it ended, and never by
/// the message of a panic, which the panic hook writes to standard error (task 8s, kind K5).
fn ended(error: &tokio::task::JoinError) -> tadoru_core::TaskEnded {
    let id = error.id().to_string().parse().unwrap_or_default();
    match error.is_panic() {
        true => tadoru_core::TaskEnded::panicked(id),
        false => tadoru_core::TaskEnded::cancelled(id),
    }
}

/// The words of the last warning of a list file that the revision lacks or holds damaged, by source.
///
/// A pass over such a file finds the same thing until a revision or a restore changes it, and a line
/// at each pass says nothing new. So the log says it once, and again only where the words change,
/// which is another revision or another damage, or where the source did something else in between.
#[derive(Debug, Default)]
struct Warned(std::sync::Mutex<std::collections::BTreeMap<blocklist::SourceId, String>>);

impl Warned {
    /// Whether `why` of source `id` is news, and it is kept as what was said.
    fn news(&self, id: &blocklist::SourceId, why: &str) -> bool {
        let Ok(mut said) = self.0.lock() else {
            return true;
        };
        match said.get(id) {
            Some(before) if before == why => false,
            _ => {
                said.insert(id.clone(), String::from(why));
                true
            }
        }
    }

    /// Forget what was said of source `id`, whose pass did something else.
    fn forget(&self, id: &blocklist::SourceId) {
        if let Ok(mut said) = self.0.lock() {
            said.remove(id);
        }
    }

    /// Keep the sources of `named` alone, so a source that left the configuration leaves no words.
    fn retain(&self, named: &[blocklist::SourceId]) {
        if let Ok(mut said) = self.0.lock() {
            said.retain(|id, _| named.contains(id));
        }
    }
}

/// Whether a failure of this kind holds until the configuration or the name changes: a hop that the
/// classifier refused. It waits the interval of the source rather than the half minute of a host
/// that is down, and it warns once.
fn lasting_kind(kind: Unreached) -> bool {
    matches!(
        kind,
        Unreached::Inside | Unreached::RedirectedInside | Unreached::Forbidden
    )
}

/// One line per source, at the level its outcome deserves. A list file that the revision lacks or
/// holds damaged warns once, as `warned` keeps it.
fn say(source: &Source, outcome: &Outcome, warned: &Warned) {
    let id = source.id().as_str();
    if !matches!(outcome, Outcome::NoFile(_))
        && !matches!(outcome, Outcome::Unreachable(kind, _) if lasting_kind(*kind))
    {
        warned.forget(source.id());
    }
    match outcome {
        Outcome::Read { counts, .. } => tracing::info!(
            source = id,
            lines = counts.lines,
            rules = counts.rules,
            duplicates = counts.duplicates,
            ignored = counts.ignored,
            unsupported = counts.unsupported,
            invalid = counts.invalid,
            "read a blocklist source"
        ),
        Outcome::Unchanged { .. } => {
            tracing::debug!(source = id, "the source has not changed");
        }
        // "keeps what it had" is what this says once a compiled set is kept.
        // Nothing is kept yet, so the message does not
        // claim it. Found by review.
        Outcome::Refused { why, .. } => tracing::warn!(
            source = id,
            reason = %why,
            "a blocklist source was refused, so it keeps the content it had"
        ),
        // The kind alone, never the text: `GET /api/logs` serves an operator, and the text can name
        // addresses and ports of the house. The record keeps the
        // text for an admin.
        Outcome::Unreachable(kind, why) if lasting_kind(*kind) => {
            if warned.news(source.id(), why) {
                tracing::warn!(
                    source = id,
                    reason = kind.coarse(),
                    "a blocklist source was not read, so it keeps the content it had and is read \
                     again at its interval. The log says so again only when that changes"
                );
            }
        }
        Outcome::Unreachable(kind, _) => tracing::warn!(
            source = id,
            reason = kind.coarse(),
            "a blocklist source could not be reached, so it keeps the content it had"
        ),
        Outcome::NoFile(why) if warned.news(source.id(), why) => tracing::warn!(
            source = id,
            reason = why.as_str(),
            "the list file of a blocklist source did not read, so it keeps the content it had and \
             is read again at its interval. The log says so again only when that changes"
        ),
        Outcome::NoFile(why) => tracing::debug!(
            source = id,
            reason = why.as_str(),
            "the list file of a blocklist source still does not read"
        ),
        // A defect here rather than a problem there, so it says so rather than blaming the host.
        Outcome::Failed(why) => tracing::error!(
            source = id,
            reason = why.as_str(),
            "this build could not read what a blocklist source answered"
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// What a test runs after a pass read the artifact of a source, and before the admission of its
    /// fetch, by the id of the source, so tests that run beside it never meet it.
    type AfterTheArtifact = (blocklist::SourceId, Box<dyn FnOnce() + Send>);
    static AFTER_THE_ARTIFACT: std::sync::Mutex<Vec<AfterTheArtifact>> =
        std::sync::Mutex::new(Vec::new());

    /// Run the hook of `id`, where a test set one.
    pub(super) fn after_the_artifact(id: &blocklist::SourceId) {
        let hook = {
            let mut hooks = AFTER_THE_ARTIFACT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            hooks
                .iter()
                .position(|(held, _)| held == id)
                .map(|at| hooks.remove(at).1)
        };
        if let Some(hook) = hook {
            hook();
        }
    }

    /// A config manager over `roots`, whose first revision is the config root as it is now.
    fn adopted(roots: &Roots) -> Arc<config::ConfigManager> {
        config::prepare(roots).expect("the roots are prepared");
        let manager = config::ConfigManager::open(roots).expect("the manager opens");
        manager
            .adopt(100)
            .expect("the adoption")
            .expect("a first revision");
        Arc::new(manager)
    }

    /// A config manager over `roots` that publishes each revision to the live configuration beside
    /// it, as a running server's does, with its first revision the config root as it is now.
    fn running(roots: &Roots) -> (Arc<Live>, Arc<config::ConfigManager>) {
        config::prepare(roots).expect("the roots are prepared");
        let live = Arc::new(Live::starting());
        let manager = config::ConfigManager::open(roots)
            .expect("the manager opens")
            .with_live(Arc::clone(&live));
        manager
            .adopt(100)
            .expect("the adoption")
            .expect("a first revision");
        (live, Arc::new(manager))
    }

    /// One command through the write path, and the revision it made with its `blocking.toml`.
    fn submitted(
        manager: &config::ConfigManager,
        payload: config::Payload,
    ) -> (u64, config::blocking::Blocking) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let at = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let command = config::Command {
            id: config::CommandId::new(format!("test-{at}")).expect("an id"),
            origin: config::ChangeOrigin::Filesystem,
            revision: None,
            payload,
        };
        let revision = manager.submit(command, 200).expect("the revision").revision;
        let blocking = manager
            .snapshot_of(revision)
            .expect("the snapshot of the revision")
            .blocking;
        (revision, blocking)
    }

    /// Each file with its text in one new revision, made or replaced, and the revision with its
    /// `blocking.toml`. The projection writes the files into the checkout too.
    fn revised(
        manager: &config::ConfigManager,
        files: &[(&str, &str)],
    ) -> (u64, config::blocking::Blocking) {
        let current = manager
            .generations()
            .current()
            .expect("the pointer reads")
            .expect("a revision runs");
        let payloads = files
            .iter()
            .map(|(path, text)| {
                let path = std::path::PathBuf::from(path);
                let content = String::from(*text);
                match manager.file_of(current, &path).expect("the file reads") {
                    Some(_) => config::Payload::ReplaceFile { path, content },
                    None => config::Payload::CreateFile { path, content },
                }
            })
            .collect();
        submitted(manager, config::Payload::Batch(payloads))
    }

    /// The revision that runs.
    fn current(manager: &config::ConfigManager) -> u64 {
        manager
            .generations()
            .current()
            .expect("the pointer reads")
            .expect("a revision runs")
    }

    /// [`pass_over`] under the revision that runs, whose list file reads.
    async fn pass_now(
        manager: &Arc<config::ConfigManager>,
        fetcher: Option<&Fetcher>,
        source: &Source,
        serving: Option<&Rules>,
        limits: gate::Limits,
    ) -> (Outcome, Option<Compiled>) {
        let revision = Revision {
            manager,
            number: current(manager),
        };
        pass_over(
            fetcher,
            &Way::direct(),
            source,
            revision,
            serving,
            limits,
            None,
            None,
        )
        .await
        .expect("the list file of the revision reads")
    }

    /// A source whose publisher answers with outside text cannot be reached, and the line that
    /// says so shows a URL by its scheme and its host alone and names no word of the publisher, in
    /// the text form and the JSON form. Each case has its own sentinels: a
    /// redirect to `ftp` with a user, a password, a path and a query; a redirect to `https` with
    /// a user and a password; an encoding of its own name; and a loop of redirects to a path and a
    /// query. The line is there, so the capture reads it. Breaks: the URL of the redirect quoted
    /// whole; the word of the encoding quoted.
    #[tokio::test]
    async fn a_publisher_that_cannot_be_followed_is_logged_with_no_text_of_it() {
        use crate::fetch::tests::{Canned, Origin};
        let looped = || {
            (0..crate::fetch::MAX_REDIRECTS + 2)
                .map(|_| Canned::status(302).with("location", "/hunter2-f?t=hunter2-g"))
                .collect::<Vec<_>>()
        };
        let cases: Vec<(Vec<Canned>, &str)> = vec![
            (
                vec![Canned::status(302).with(
                    "location",
                    "ftp://user:hunter2-a@example.test/hunter2-b?t=hunter2-c",
                )],
                "ftp://example.test is not https",
            ),
            (
                vec![Canned::status(302).with("location", "https://user:hunter2-d@example.test/x")],
                "https://example.test carries a user or a password",
            ),
            (
                vec![Canned::ok(b"ads.example\n").with("content-encoding", "hunter2-e")],
                "an encoding other than gzip",
            ),
            (looped(), "and the last one named https://localhost:"),
        ];
        for (answers, said) in cases {
            let origin = Origin::start(answers).await;
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("config");
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(
                root.join("blocking.toml"),
                format!("[[source]]\nid = \"ours\"\nurl = {:?}\n", origin.url("/l")),
            )
            .unwrap();
            let decided = |at: std::path::PathBuf| config::Decided {
                path: at,
                source: config::Source::Flag,
            };
            let roots = Roots {
                config: decided(root.clone()),
                state: decided(dir.path().join("state")),
                runtime: decided(dir.path().join("run")),
            };
            let blocking = config::blocking::Blocking::read(&root.join("blocking.toml"))
                .expect("a checked file");
            let source = blocking.sources().first().expect("the source").clone();
            let manager = adopted(&roots);
            let fetcher = origin.fetcher();
            let (outcome, _) = pass_now(
                &manager,
                Some(&fetcher),
                &source,
                None,
                gate::Limits::published(),
            )
            .await;
            let Outcome::Unreachable(kind, why) = &outcome else {
                panic!("{said}: {outcome:?}");
            };
            assert!(why.contains(said), "{why}");
            // The line holds the kind and no text of the failure: an operator reads the log.
            for json in [false, true] {
                let logged = crate::store::tests::logged_as(json, || {
                    say(&source, &outcome, &Warned::default())
                });
                assert!(logged.contains("could not be reached"), "{json}: {logged}");
                assert!(logged.contains(kind.coarse()), "{json}: {logged}");
                assert!(!logged.contains(said), "{json}: {logged}");
                assert!(!logged.contains("hunter2"), "{json}: {logged}");
            }
        }
    }

    /// A body far short of the count its own header declares is refused, with both numbers.
    ///
    /// The sampled fixture is that shape already: a published header over a sample of the body
    /// (`../blocklist/tests/lists/README.md`). So this gate meets a real file rather than one a
    /// test made up, and the shape is the one a download cut short by a proxy has.
    #[tokio::test]
    async fn a_body_short_of_what_its_header_declares_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../blocklist/tests/lists/oisd-domainswild2.txt");
        std::fs::copy(&published, root.join("blocklists/ours.txt")).unwrap();
        std::fs::write(
            root.join("blocking.toml"),
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        )
        .unwrap();

        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        let blocking =
            config::blocking::Blocking::read(&root.join("blocking.toml")).expect("a checked file");
        let source = blocking.sources().first().expect("the source").clone();

        // A good body first, so this proves the refusal keeps what was there rather than starting
        // from nothing. Found by review of a test that began with an empty state root.
        let good: String = (0..500).map(|at| format!("n{at}.example.com\n")).collect();
        std::fs::write(root.join("blocklists/ours.txt"), &good).unwrap();
        let manager = adopted(&roots);
        let (first, held_now) =
            pass_now(&manager, None, &source, None, gate::Limits::published()).await;
        assert!(matches!(first, Outcome::Read { .. }), "{first:?}");
        let serving = held_now.expect("a compiled set").rules;
        let paths = store::Paths::of(&roots.state.path, source.id());
        let artifact_before = std::fs::read(&paths.artifact).expect("the artifact");

        // Then the sample, whose header declares the whole published file's count, in a revision.
        let sample = std::fs::read_to_string(&published).expect("the fixture");
        revised(&manager, &[("blocklists/ours.txt", &sample)]);
        let (outcome, compiled) = pass_now(
            &manager,
            None,
            &source,
            Some(&serving),
            gate::Limits::published(),
        )
        .await;
        let Outcome::Refused { why, body, .. } = &outcome else {
            panic!("a sample of a published body was not refused: {outcome:?}");
        };
        // The refusal names the body it refused, which is what a record carries so the same one is
        // recognized next time.
        assert!(body.is_some(), "a refused body was not named");
        // The gate's own value, so the numbers are there to read rather than words to parse.
        assert!(
            matches!(
                why,
                gate::Refusal::Drifted {
                    declared: 56_071,
                    limit: 5,
                    ..
                }
            ),
            "{why:?}"
        );
        assert!(why.to_string().contains("percent short"), "{why}");
        assert!(compiled.is_none(), "a refused body became a set anyway");

        // What was on disk before is still there, byte for byte, so the source keeps what it had.
        assert_eq!(
            std::fs::read(&paths.artifact).expect("the artifact"),
            artifact_before,
            "a refused body replaced the artifact"
        );
        assert_eq!(
            std::fs::read(&paths.body).expect("the body"),
            good.into_bytes(),
            "a refused body replaced the body beside it"
        );
    }

    /// What a publisher declares about their own file lands in the record.
    ///
    /// The title and the version are what an operator reads in a report, and the expiry is what
    /// shortens this source's interval. All three come off the header of a real file.
    #[tokio::test]
    async fn what_the_header_declares_lands_in_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../blocklist/tests/lists/hagezi-pro-onlydomains.txt");
        let whole = std::fs::read_to_string(&published).expect("the fixture");
        // Without the count line, for the reason the test above gives.
        let body: Vec<u8> = whole
            .lines()
            .filter(|line| !line.starts_with("# Number of entries:"))
            .flat_map(|line| [line.as_bytes(), b"\n"].concat())
            .collect();
        std::fs::write(root.join("blocklists/ours.txt"), &body).unwrap();
        std::fs::write(
            root.join("blocking.toml"),
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        )
        .unwrap();

        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        let blocking =
            config::blocking::Blocking::read(&root.join("blocking.toml")).expect("a checked file");
        let source = blocking.sources().first().expect("the source").clone();

        let manager = adopted(&roots);
        let (outcome, _) = pass_now(&manager, None, &source, None, gate::Limits::published()).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");

        let found = store::held(&roots.state.path, source.id()).expect("a pair");
        assert_eq!(
            found.artifact.record.title.as_deref(),
            Some("HaGeZi's Multi PRO - extended protection (recommended)")
        );
        assert_eq!(
            found.artifact.record.listver.as_deref(),
            Some("2026.0915.0823.41")
        );
        assert_eq!(
            found.artifact.record.expires,
            Some(8 * 60),
            "eight hours, as the header writes it"
        );
        assert_eq!(
            found.artifact.record.declared, None,
            "the line was taken out"
        );
    }

    /// A path source is read with the same bound a fetch has.
    #[test]
    fn a_file_source_is_read_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ours.txt"), "ads.example.com\n").unwrap();
        assert_eq!(
            read_source(dir.path(), std::path::Path::new("ours.txt"), 1024).unwrap(),
            b"ads.example.com\n".to_vec()
        );

        std::fs::write(dir.path().join("big.txt"), vec![b'a'; 2048]).unwrap();
        let said = read_source(dir.path(), std::path::Path::new("big.txt"), 1024)
            .expect_err("past the bound");
        assert!(
            matches!(said, Problem::TooLarge { limit: 1024, .. }),
            "{said:?}"
        );

        assert!(read_source(dir.path(), std::path::Path::new("nowhere.txt"), 1024).is_err());
    }

    /// A published list, read from a file inside the config root, through the whole pass.
    ///
    /// Not `read_source` on its own: the configuration is a `blocking.toml` this test writes,
    /// the source is the one `config` checked out of it, and `pass` is what the refresh loop
    /// calls per source. So the outcome, the gates and the compiled set are the ones a running
    /// server would get. The body is one of the four published files the reader is held to
    /// (`../blocklist/tests/lists/README.md`), so the numbers the gates see are a real list's.
    /// Found by review of a test that called the read and stopped there.
    #[tokio::test]
    async fn a_published_list_read_from_disk_passes_the_whole_pass() {
        let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../blocklist/tests/lists/oisd-domainswild2.txt");
        // The fixture's header declares the whole published file's count over a sample of its body
        // (`../blocklist/tests/lists/README.md`), so the declared count gate refuses it as it
        // stands. That is the gate working, and it has its own test below. Here the count line goes,
        // so what this measures is the rest of the pass.
        let whole = std::fs::read_to_string(&published).expect("the fixture");
        let body: Vec<u8> = whole
            .lines()
            .filter(|line| !line.starts_with("# Entries:"))
            .flat_map(|line| [line.as_bytes(), b"\n"].concat())
            .collect();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        std::fs::write(root.join("blocklists/ours.txt"), &body).unwrap();
        std::fs::write(
            root.join("blocking.toml"),
            "[[source]]\nid = \"oisd-small\"\npath = \"blocklists/ours.txt\"\n",
        )
        .unwrap();

        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        let blocking =
            config::blocking::Blocking::read(&root.join("blocking.toml")).expect("a checked file");
        let source = blocking.sources().first().expect("the source");

        let manager = adopted(&roots);
        let (outcome, compiled) =
            pass_now(&manager, None, source, None, gate::Limits::published()).await;
        let Outcome::Read { counts, .. } = &outcome else {
            panic!("a published list did not read: {outcome:?}");
        };
        assert_eq!(counts.invalid, 0, "a published body holds no invalid line");
        assert_eq!(counts.unsupported, 0);
        assert!(counts.rules > 1000, "{} rules", counts.rules);

        // And the set it compiled blocks a name the file names, under the id the configuration
        // gave it.
        let compiled = compiled.expect("a compiled set");
        assert_eq!(compiled.id.as_str(), "oisd-small");
        let first = String::from_utf8(
            body.split(|byte| *byte == b'\n')
                .find(|line| !line.is_empty() && !line.starts_with(b"#"))
                .expect("a name in the body")
                .to_vec(),
        )
        .expect("text");
        let key = blocklist::Key::new(first.split('.').map(str::as_bytes)).expect("a key");
        assert!(
            matches!(compiled.decide(&key), blocklist::Decision::Blocked(_)),
            "the compiled set does not block {first}"
        );
    }

    /// A pass writes the pair, and a start after it serves that content with no fetch.
    ///
    /// This is the whole point of the artifact: an upgrade or a restart blocks from the first
    /// millisecond rather than after a fetch of every source. The source here is a file, so the
    /// test needs no network, and the second half deletes the file to prove the content came off
    /// the disk rather than out of the config root again.
    #[tokio::test]
    async fn a_pass_writes_the_pair_and_a_start_serves_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        let names: String = (0..200).map(|at| format!("n{at}.example.com\n")).collect();
        std::fs::write(root.join("blocklists/ours.txt"), &names).unwrap();
        std::fs::write(
            root.join("blocking.toml"),
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        )
        .unwrap();

        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        let blocking =
            config::blocking::Blocking::read(&root.join("blocking.toml")).expect("a checked file");
        let source = blocking.sources().first().expect("the source").clone();

        // The revision that runs holds the file, as the config root of a first boot does.
        let manager = adopted(&roots);
        let blocking = manager.snapshot_of(1).expect("the first revision").blocking;

        // The pass, which reads the file of the revision and writes the pair.
        let (outcome, compiled) =
            pass_now(&manager, None, &source, None, gate::Limits::published()).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
        let compiled = compiled.expect("a compiled set");

        let paths = store::Paths::of(&roots.state.path, source.id());
        assert!(paths.body.exists(), "the body was not written");
        assert!(paths.artifact.exists(), "the artifact was not written");

        // The file in the config root goes, the way it would if somebody moved it. What is on
        // disk in the state root is what a start serves, held to the file of the revision.
        std::fs::remove_file(root.join("blocklists/ours.txt")).unwrap();
        let found = store::held(&roots.state.path, source.id()).expect("a matched pair");
        assert_eq!(found.body, Some(names.into_bytes()));
        assert_eq!(found.artifact.inputs, source.inputs());
        assert_eq!(found.artifact.rules, compiled.rules);
        assert_eq!(found.artifact.record.url, "blocklists/ours.txt");
        assert_eq!(
            found.artifact.record.local, None,
            "a list file of a revision records no size and time: the revision and the checksum \
             say which file it is"
        );
        assert!(found.artifact.record.fetched > 0);

        // And that pair is what a start publishes, under the id the configuration names. A start
        // does this before it binds a listener, so the sources come from the generation rather
        // than from anything published yet.
        let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        load(&manager, 1, &blocking, &sources).await;

        let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
        let serving = sources.load();
        let set = serving.get(&key).expect("the set the revision names");
        assert_eq!(set.counts.rules, 200);
        assert!(matches!(
            set.decide(&blocklist::Key::new([b"n7".as_slice(), b"example", b"com"]).unwrap()),
            blocklist::Decision::Blocked(_)
        ));
    }

    /// A block source is held to its block rules, and its set takes the scope of the source, in a
    /// pass and in the load of a start, as before a source had an action. The body holds two block
    /// rules and three `@@` rules under `exceptions = "global"`, so a floor of three refuses it and
    /// a floor of two passes it, and a floor that counted the allow rules would pass both. Break:
    /// pass `Action::Allow` to the gate of the pass or of the load, or compile with
    /// `Exceptions::Source` in place of the scope.
    #[tokio::test]
    async fn a_block_source_is_held_to_its_block_rules_with_its_scope() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        std::fs::write(
            root.join("blocklists/ours.txt"),
            "a.example.com\nb.example.com\n@@||ok.a.example.com^\n@@||ok.b.example.com^\n\
             @@||c.example.org^\n",
        )
        .unwrap();
        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        // Each `blocking.toml` is a revision, which holds the list file of the config root.
        let manager = adopted(&roots);
        let file = |floor: u32| {
            revised(
                &manager,
                &[(
                    "blocking.toml",
                    &format!(
                        "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n\
                         exceptions = \"global\"\nmin_rules = {floor}\n"
                    ),
                )],
            )
        };

        let (_, strict) = file(3);
        let source = strict.sources()[0].clone();
        let (outcome, compiled) =
            pass_now(&manager, None, &source, None, strict.limits_for(&source)).await;
        let Outcome::Refused { why, .. } = &outcome else {
            panic!("two block rules passed a floor of three: {outcome:?}");
        };
        assert_eq!(
            why,
            &gate::Refusal::TooFew {
                rules: 2,
                floor: 3,
                action: blocklist::Action::Block,
            }
        );
        assert!(compiled.is_none());

        let (loosened, loose) = file(2);
        let source = loose.sources()[0].clone();
        let (outcome, compiled) =
            pass_now(&manager, None, &source, None, loose.limits_for(&source)).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
        let compiled = compiled.expect("a compiled set");
        assert_eq!(compiled.scope, blocklist::Exceptions::Global);
        assert_eq!(compiled.rules.len(), 5, "the set holds its allow rules too");

        // A start loads the stored set with the same scope, and holds it to the same floor.
        let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
        let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        load(&manager, loosened, &loose, &sources).await;
        assert_eq!(
            sources.load().get(&key).map(|set| set.scope),
            Some(blocklist::Exceptions::Global)
        );
        let (tightened, strict) = file(3);
        let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        load(&manager, tightened, &strict, &sources).await;
        assert!(
            sources.load().is_empty(),
            "a stored set of two block rules loaded under a floor of three"
        );
    }

    /// An allow source compiles every rule of its body as allow, with the global scope, and is held
    /// to the floor of its allow rules, in a pass and in the load of a start. The body holds two
    /// plain names, a `||name^` line and an `@@` line, so a floor of five refuses it with the words
    /// of the action and a floor of four passes it. A start then loads the stored set with the
    /// global scope, under the key of the allow source. A change of the action back to block gives
    /// the source another key, and leaves the stored set unloaded. Break: compile with the block
    /// reading, take `exceptions` in place of the scope, hold the gate of the pass or of the load
    /// to block rules, or leave the action out of the fingerprint.
    #[tokio::test]
    async fn an_allow_source_is_held_to_its_allow_rules_with_the_global_scope() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        std::fs::write(
            root.join("blocklists/fixes.txt"),
            "a.example.com\nb.example.com\n||c.example.org^\n@@||ok.example.net^\n",
        )
        .unwrap();
        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        // Each `blocking.toml` is a revision, which holds the list file of the config root.
        let manager = adopted(&roots);
        let file = |action: &str, floor: u32| {
            revised(
                &manager,
                &[(
                    "blocking.toml",
                    &format!(
                        "[[source]]\nid = \"fixes\"\npath = \"blocklists/fixes.txt\"\n\
                         {action}min_rules = {floor}\n"
                    ),
                )],
            )
        };
        let allow = "action = \"allow\"\n";

        let (_, strict) = file(allow, 5);
        let source = strict.sources()[0].clone();
        let (outcome, compiled) =
            pass_now(&manager, None, &source, None, strict.limits_for(&source)).await;
        let Outcome::Refused { why, .. } = &outcome else {
            panic!("four allow rules passed a floor of five: {outcome:?}");
        };
        assert_eq!(
            why,
            &gate::Refusal::TooFew {
                rules: 4,
                floor: 5,
                action: blocklist::Action::Allow,
            }
        );
        assert!(why.to_string().contains("allow rules"), "{why}");
        assert!(compiled.is_none());

        let (loosened, loose) = file(allow, 4);
        let source = loose.sources()[0].clone();
        let (outcome, compiled) =
            pass_now(&manager, None, &source, None, loose.limits_for(&source)).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
        let compiled = compiled.expect("a compiled set");
        assert_eq!(compiled.scope, blocklist::Exceptions::Global);
        assert_eq!(compiled.rules.rules_of(blocklist::Action::Allow), 4);
        assert_eq!(compiled.rules.rules_of(blocklist::Action::Block), 0);
        for name in [
            &[b"a".as_slice(), b"example", b"com"][..],
            &[b"x", b"c", b"example", b"org"],
        ] {
            let key = blocklist::Key::new(name.iter().copied()).unwrap();
            assert!(
                matches!(compiled.decide(&key), blocklist::Decision::Allowed(_)),
                "{name:?}"
            );
        }

        // A restart: the stored set loads with the global scope, under the key of the allow source.
        let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
        let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        load(&manager, loosened, &loose, &sources).await;
        let serving = sources.load();
        let set = serving
            .get(&key)
            .expect("the stored set of the allow source");
        assert_eq!(set.scope, blocklist::Exceptions::Global);
        assert_eq!(set.rules.rules_of(blocklist::Action::Allow), 4);
        let (tightened, strict) = file(allow, 5);
        let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        load(&manager, tightened, &strict, &sources).await;
        assert!(
            sources.load().is_empty(),
            "a stored set of four allow rules loaded under a floor of five"
        );

        // The same source turned back to block: the stored set was compiled as allow, so it does
        // not load, and the pass reads the file again.
        let (blocked, block) = file("", 1);
        assert_ne!(
            block.sources()[0].inputs(),
            source.inputs(),
            "a block source has the key of the allow source of before"
        );
        let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        load(&manager, blocked, &block, &sources).await;
        assert!(
            sources.load().is_empty(),
            "a set compiled as allow loaded for a block source"
        );
    }

    /// A block source keeps its stored set across the upgrade that brought the key `action`. The
    /// pass writes the fingerprint of the build before the key into the artifact, the literal that
    /// `config` holds for the default settings, and a start serves that artifact. Break: hash the
    /// action of a block source into its fingerprint.
    #[tokio::test]
    async fn a_block_source_keeps_its_stored_set_across_the_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        std::fs::write(root.join("blocklists/ours.txt"), "a.example.com\n").unwrap();
        std::fs::write(
            root.join("blocking.toml"),
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        )
        .unwrap();
        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        let manager = adopted(&roots);
        let blocking = manager.snapshot_of(1).expect("the first revision").blocking;
        let source = blocking.sources()[0].clone();
        let (outcome, _) =
            pass_now(&manager, None, &source, None, blocking.limits_for(&source)).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");

        let before = "ab1bd3845f76b4618ec9f6954415095917c2cb0c65040a76b78073360121be26";
        let found = store::held(&roots.state.path, source.id()).expect("a matched pair");
        assert_eq!(found.artifact.inputs.to_string(), before);

        let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        load(&manager, 1, &blocking, &sources).await;
        let key = blocklist::SourceKey::new(
            source.id().clone(),
            blocklist::Checksum::parse(before).expect("a checksum"),
        );
        assert!(
            sources.load().get(&key).is_some(),
            "the stored set of a block source did not load under the fingerprint of before"
        );
    }

    /// The roots of a test in `dir`, with a list file and a `blocking.toml` that names it in the
    /// config root, which a first revision then holds.
    fn listed(dir: &std::path::Path, list: &str) -> Roots {
        let root = dir.join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        std::fs::write(root.join("blocklists/ours.txt"), list).unwrap();
        std::fs::write(
            root.join("blocking.toml"),
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        )
        .unwrap();
        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        Roots {
            config: decided(root),
            state: decided(dir.join("state")),
            runtime: decided(dir.join("run")),
        }
    }

    /// `body` against the file `blocklists/ours.txt` of `revision`, as a start reads it.
    fn against(
        manager: &config::ConfigManager,
        revision: u64,
        body: &blocklist::Checksum,
    ) -> Result<(), NotTheFile> {
        let path = std::path::Path::new("blocklists/ours.txt");
        judged(revision_file(manager, revision, path), revision, path, body)
    }

    /// What a start under `revision` serves, as the ids of the sources.
    async fn served(
        manager: &Arc<config::ConfigManager>,
        revision: u64,
        blocking: &config::blocking::Blocking,
    ) -> Vec<String> {
        let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        let loaded = load(manager, revision, blocking, &sources).await;
        let serving = sources.load();
        assert_eq!(
            loaded.len(),
            blocking
                .sources()
                .iter()
                .filter(|source| serving
                    .get(&blocklist::SourceKey::new(
                        source.id().clone(),
                        source.inputs()
                    ))
                    .is_some())
                .count(),
            "the times of the sets that loaded are not the sets that serve"
        );
        loaded.keys().map(|id| String::from(id.as_str())).collect()
    }

    /// A pass over the one source of `blocking`, which reads the list file of the revision that
    /// runs.
    async fn passed(
        manager: &Arc<config::ConfigManager>,
        blocking: &config::blocking::Blocking,
    ) -> Outcome {
        let source = blocking.sources()[0].clone();
        let limits = blocking.limits_for(&source);
        pass_now(manager, None, &source, None, limits).await.0
    }

    /// The pair that a build before task 12 wrote for the one source of `blocking` from `body`, a
    /// hand edit of the checkout that no revision took: that build read the list file of the
    /// checkout.
    async fn stored_from_checkout(
        manager: &Arc<config::ConfigManager>,
        blocking: &config::blocking::Blocking,
        body: &str,
    ) -> Outcome {
        let source = &blocking.sources()[0];
        let arrived = Arrived::File {
            bytes: body.as_bytes().to_vec(),
        };
        let limits = blocking.limits_for(source);
        let roots = manager.roots();
        let named = named_origin(source);
        read_and_publish(source, roots, arrived, named, None, limits, None, false)
            .await
            .0
    }

    /// A start serves the stored set of a list file only where it was compiled from the file of the
    /// running revision. Three ways to a stored set of another file: a crash
    /// between the revision of an upload and its pass, a rollback to an older file after a pass
    /// over a newer one, and a pass over a hand edit of the checkout that no revision took. None
    /// serves, and the stored set of the file of the revision does. A revision that holds no file at
    /// the path serves nothing either. Break: leave out the read of the file in `load`, compare the
    /// checksum of the file of the checkout, or answer `Ok` where the revision holds no file.
    #[tokio::test]
    async fn a_start_serves_no_stored_set_of_another_list_file() {
        let dir = tempfile::tempdir().unwrap();
        // Each file keeps three names of four, so the continuity gate passes each pass.
        let names = |last: &str| {
            format!("a.example.com\nb.example.com\nc.example.com\n{last}.example.com\n")
        };
        let roots = listed(dir.path(), &names("d"));
        let manager = adopted(&roots);
        let first = manager.snapshot_of(1).expect("the first revision").blocking;
        assert!(matches!(
            passed(&manager, &first).await,
            Outcome::Read { .. }
        ));
        assert_eq!(served(&manager, 1, &first).await, ["ours"]);

        // The upload: a revision with another file, and a stop before its pass.
        let (uploaded, upload) = revised(&manager, &[("blocklists/ours.txt", &names("e"))]);
        assert_eq!(
            served(&manager, uploaded, &upload).await,
            Vec::<String>::new(),
            "the stored set of the file before the upload served"
        );

        // The pass of the upload, then a rollback to the first file: the stored set is newer.
        let outcome = passed(&manager, &upload).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
        assert_eq!(served(&manager, uploaded, &upload).await, ["ours"]);
        let (rolled, back) = submitted(&manager, config::Payload::Rollback { to: 1 });
        assert_eq!(
            served(&manager, rolled, &back).await,
            Vec::<String>::new(),
            "the newer stored set served after a rollback to an older file"
        );

        // The stored set of a hand edit of the checkout that no revision took, as a build before
        // task 12 wrote it.
        std::fs::write(roots.config.path.join("blocklists/ours.txt"), names("f")).unwrap();
        let outcome = stored_from_checkout(&manager, &back, &names("f")).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
        assert_eq!(
            served(&manager, rolled, &back).await,
            Vec::<String>::new(),
            "the stored set of a hand edit that no revision took served"
        );
        let stored = store::held(&roots.state.path, back.sources()[0].id()).expect("the set");
        assert!(matches!(
            against(&manager, rolled, &stored.artifact.record.body),
            Err(NotTheFile::Other { revision, .. }) if revision == rolled
        ));

        // A pass, with the hand edit still in the checkout: it reads the file of the revision, and
        // that serves.
        assert!(matches!(
            passed(&manager, &back).await,
            Outcome::Read { .. }
        ));
        assert_eq!(served(&manager, rolled, &back).await, ["ours"]);

        // A revision that holds no file at the path of the source.
        let (gone, without) = submitted(
            &manager,
            config::Payload::DeleteFile {
                path: std::path::PathBuf::from("blocklists/ours.txt"),
            },
        );
        assert_eq!(served(&manager, gone, &without).await, Vec::<String>::new());
        assert!(matches!(
            against(&manager, gone, &stored.artifact.record.body),
            Err(NotTheFile::Absent { revision, .. }) if revision == gone
        ));
    }

    /// The stored body of `id` taken away, so a start has no body in memory and reads the file of
    /// the revision.
    fn without_body(roots: &Roots, id: &str) {
        let id = blocklist::SourceId::new(id).expect("an id");
        std::fs::remove_file(store::Paths::of(&roots.state.path, &id).body).expect("the body");
    }

    /// A list file of the revision that does not read as the manifest recorded it: `revision_file`
    /// says why, and a start with no stored body in memory serves nothing for the source (review
    /// LS2-A-004). Break: take a refused read of `file_of` as the file, or serve where the read
    /// failed.
    #[tokio::test]
    async fn a_start_serves_nothing_from_a_damaged_list_file_of_the_revision() {
        let dir = tempfile::tempdir().unwrap();
        let roots = listed(dir.path(), "a.example.com\n");
        let manager = adopted(&roots);
        let blocking = manager.snapshot_of(1).expect("the first revision").blocking;
        assert!(matches!(
            passed(&manager, &blocking).await,
            Outcome::Read { .. }
        ));
        without_body(&roots, "ours");
        assert_eq!(served(&manager, 1, &blocking).await, ["ours"]);

        // Another inode in place of the file, so a file that another generation links stays as it
        // was.
        let file = manager
            .generations()
            .directory(1)
            .join("blocklists/ours.txt");
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "b.example.com\n").unwrap();
        let stored = store::held(&roots.state.path, blocking.sources()[0].id()).expect("the set");
        assert!(matches!(
            against(&manager, 1, &stored.artifact.record.body),
            Err(NotTheFile::Unreadable { revision: 1, .. })
        ));
        assert_eq!(served(&manager, 1, &blocking).await, Vec::<String>::new());
    }

    /// A list file of the generation replaced after `verified_current` and before `snapshot_of`
    /// (review LS2-C2-001, decision 429): the snapshot then reads the new file, and its
    /// `list_digest` describes it. A stored set of the new file serves neither with its stored body
    /// in memory, which the manifest of the revision judges, nor without it, which the read of
    /// `file_of` judges. Break: compare the stored body with `list_digest` of the snapshot.
    #[tokio::test]
    async fn a_list_file_replaced_after_the_check_of_the_revision_does_not_serve() {
        let dir = tempfile::tempdir().unwrap();
        let four = |last: &str| {
            format!("a.example.com\nb.example.com\nc.example.com\n{last}.example.com\n")
        };
        let roots = listed(dir.path(), &four("d"));
        let manager = adopted(&roots);
        let first = manager.snapshot_of(1).expect("the first revision").blocking;
        assert!(matches!(
            passed(&manager, &first).await,
            Outcome::Read { .. }
        ));
        // A pass over a hand edit of the checkout by a build before task 12, so the stored set is
        // of the other file.
        let outcome = stored_from_checkout(&manager, &first, &four("e")).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");

        assert_eq!(manager.verified_current().expect("the check"), Some(1));
        let file = manager
            .generations()
            .directory(1)
            .join("blocklists/ours.txt");
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, four("e")).unwrap();
        let later = manager.snapshot_of(1).expect("the snapshot").blocking;
        assert_ne!(
            later.sources()[0].list_digest(),
            first.sources()[0].list_digest(),
            "the snapshot did not read the replaced file"
        );
        assert_eq!(served(&manager, 1, &later).await, Vec::<String>::new());
        without_body(&roots, "ours");
        assert_eq!(served(&manager, 1, &later).await, Vec::<String>::new());
    }

    /// A list file with a byte that is not UTF-8, taken as bytes: the stored set of the
    /// same bytes serves, by the digest with the stored body in memory and by the read of the file
    /// without it, and a revision with other bytes serves neither. Break: compare a lossy text of
    /// the file, or the digest of another file.
    #[tokio::test]
    async fn a_list_file_that_is_not_text_serves_only_with_its_own_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let roots = listed(dir.path(), "");
        let list = |last: u8| {
            // Many names to the one line that is not text, so the share of invalid lines passes.
            let mut bytes: Vec<u8> = (0..40)
                .flat_map(|at| format!("n{at}.example.com\n").into_bytes())
                .collect();
            bytes.extend_from_slice(&[b'd', last, b'.', b'e', b'x', b'\n']);
            bytes
        };
        std::fs::write(roots.config.path.join("blocklists/ours.txt"), list(0xe9)).unwrap();
        let manager = adopted(&roots);
        let first = manager.snapshot_of(1).expect("the first revision").blocking;
        assert!(first.sources()[0].list_digest().is_some());
        let outcome = passed(&manager, &first).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");
        assert_eq!(served(&manager, 1, &first).await, ["ours"]);

        let (other, changed) = submitted(
            &manager,
            config::Payload::ReplaceBytes {
                path: std::path::PathBuf::from("blocklists/ours.txt"),
                content: list(0xe8),
            },
        );
        assert_ne!(
            changed.sources()[0].list_digest(),
            first.sources()[0].list_digest()
        );
        assert_eq!(
            served(&manager, other, &changed).await,
            Vec::<String>::new()
        );

        without_body(&roots, "ours");
        assert_eq!(served(&manager, 1, &first).await, ["ours"]);
        assert_eq!(
            served(&manager, other, &changed).await,
            Vec::<String>::new()
        );
    }

    /// Two sources that read one list file, with stored sets of two bodies of it: only the set of
    /// the file of the revision serves, with the stored bodies in memory and without them, where the
    /// start reads the file once for both. Break: keep what the first source
    /// judged for the path in place of the file, or compare the body of the first source.
    #[tokio::test]
    async fn sources_that_share_a_list_file_are_judged_each_against_it() {
        let dir = tempfile::tempdir().unwrap();
        let names = |last: &str| {
            format!("a.example.com\nb.example.com\nc.example.com\n{last}.example.com\n")
        };
        let roots = listed(dir.path(), &names("d"));
        std::fs::write(
            roots.config.path.join("blocking.toml"),
            "[[source]]\nid = \"one\"\npath = \"blocklists/ours.txt\"\n\n\
             [[source]]\nid = \"two\"\npath = \"./blocklists/ours.txt\"\n",
        )
        .unwrap();
        let manager = adopted(&roots);
        let first = manager.snapshot_of(1).expect("the first revision").blocking;
        let pass_of = |blocking: &config::blocking::Blocking, id: &str| {
            let source = blocking
                .sources()
                .iter()
                .find(|source| source.id().as_str() == id)
                .expect("the source")
                .clone();
            let limits = blocking.limits_for(&source);
            let manager = Arc::clone(&manager);
            async move { pass_now(&manager, None, &source, None, limits).await.0 }
        };
        assert!(matches!(pass_of(&first, "one").await, Outcome::Read { .. }));
        assert!(matches!(pass_of(&first, "two").await, Outcome::Read { .. }));
        assert_eq!(served(&manager, 1, &first).await, ["one", "two"]);

        // A new file, and a pass over the second source alone.
        let (newer, second) = revised(&manager, &[("blocklists/ours.txt", &names("e"))]);
        assert!(matches!(
            pass_of(&second, "two").await,
            Outcome::Read { .. }
        ));
        assert_eq!(served(&manager, newer, &second).await, ["two"]);
        assert_eq!(served(&manager, 1, &first).await, ["one"]);

        without_body(&roots, "one");
        without_body(&roots, "two");
        assert_eq!(served(&manager, newer, &second).await, ["two"]);
        assert_eq!(served(&manager, 1, &first).await, ["one"]);
    }

    /// The same bytes are not the same set. A stored set of the file of the
    /// revision does not serve under another `action`, `subtree` or `format`, which change the
    /// compile, nor under a `min_rules` that it does not reach, which changes its judgment. The
    /// pass then compiles the file again, or refuses it. A change of `refresh_hours` alone keeps the
    /// set. Break: serve a set whose body is the file of the revision whatever its inputs, or skip
    /// the gates of a stored set.
    #[tokio::test]
    async fn a_stored_set_of_the_same_bytes_under_other_settings_does_not_serve() {
        let dir = tempfile::tempdir().unwrap();
        let roots = listed(
            dir.path(),
            "||a.example.com^\n||b.example.com^\n||c.example.com^\n",
        );
        let manager = adopted(&roots);
        let first = manager.snapshot_of(1).expect("the first revision").blocking;
        assert!(matches!(
            passed(&manager, &first).await,
            Outcome::Read { .. }
        ));
        let base = "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n";

        let (kept, interval) = revised(
            &manager,
            &[("blocking.toml", &format!("{base}refresh_hours = 12\n"))],
        );
        assert_eq!(served(&manager, kept, &interval).await, ["ours"]);

        let mut changed = Vec::new();
        for key in [
            "action = \"allow\"",
            "subtree = false",
            "format = \"abp\"",
            "min_rules = 4",
        ] {
            let (revision, blocking) =
                revised(&manager, &[("blocking.toml", &format!("{base}{key}\n"))]);
            assert_eq!(
                served(&manager, revision, &blocking).await,
                Vec::<String>::new(),
                "the stored set of the same bytes served under {key}"
            );
            changed.push((key, blocking));
        }
        for (key, blocking) in &changed {
            let outcome = passed(&manager, blocking).await;
            match *key {
                "min_rules = 4" => assert!(
                    matches!(
                        outcome,
                        Outcome::Refused {
                            why: gate::Refusal::TooFew {
                                rules: 3,
                                floor: 4,
                                ..
                            },
                            ..
                        }
                    ),
                    "{outcome:?}"
                ),
                _ => assert!(
                    matches!(outcome, Outcome::Read { .. }),
                    "{key}: {outcome:?}"
                ),
            }
        }
    }

    /// A 304 publishes the stored set of a block source with the scope of the source, and holds it
    /// to the floor of its block rules, as the load of a start does. The body holds two block rules
    /// and three `@@` rules under `exceptions = "global"`, so a floor of three refuses the stored
    /// set and a floor of two keeps it. Break: compile the stored set of a 304 with
    /// `Exceptions::Source`, or pass `Action::Allow` to its gate.
    #[tokio::test]
    async fn a_304_keeps_the_scope_and_the_floor_of_a_block_source() {
        use crate::fetch::tests::{Canned, Origin};

        let body = b"a.example.com\nb.example.com\n@@||ok.a.example.com^\n@@||ok.b.example.com^\n\
                     @@||c.example.org^\n";
        let origin = Origin::start(vec![
            Canned::ok(body).with("ETag", "\"v1\""),
            Canned::status(304),
            Canned::status(304),
        ])
        .await;
        let fetcher = origin.fetcher();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(&root).unwrap();
        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        let file = |floor: u32| {
            std::fs::write(
                root.join("blocking.toml"),
                format!(
                    "{}exceptions = \"global\"\nmin_rules = {floor}\n",
                    url_source("ours", &origin, "/list.txt")
                ),
            )
            .unwrap();
            config::blocking::Blocking::read(&root.join("blocking.toml")).expect("a checked file")
        };

        let loose = file(2);
        let manager = adopted(&roots);
        let source = loose.sources()[0].clone();
        let pass = |limits| pass_now(&manager, Some(&fetcher), &source, None, limits);
        let (outcome, _) = pass(loose.limits_for(&source)).await;
        assert!(matches!(outcome, Outcome::Read { .. }), "{outcome:?}");

        let (outcome, compiled) = pass(loose.limits_for(&source)).await;
        assert!(matches!(outcome, Outcome::Unchanged { .. }), "{outcome:?}");
        let compiled = compiled.expect("the stored set");
        assert_eq!(compiled.scope, blocklist::Exceptions::Global);
        assert_eq!(compiled.rules.len(), 5, "the set holds its allow rules too");

        // The floor is a number of the source, so the limits come from the source of the new file.
        let strict = file(3);
        let (outcome, compiled) = pass(strict.limits_for(&strict.sources()[0])).await;
        let Outcome::Refused { why, .. } = &outcome else {
            panic!("two block rules passed a floor of three on a 304: {outcome:?}");
        };
        assert_eq!(
            why,
            &gate::Refusal::TooFew {
                rules: 2,
                floor: 3,
                action: blocklist::Action::Block,
            }
        );
        assert!(compiled.is_none());
    }

    /// A link that arrived after the revision was made is refused as the file is read, at the
    /// last step of the path and at a directory on the way. The first version of this test
    /// made no link at all, so it passed against code that could not catch one. Found by
    /// review.
    #[cfg(unix)]
    #[test]
    fn a_link_that_arrived_later_is_refused_as_it_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "somebody.else\n").unwrap();

        // A link where the file should be.
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), root.join("ours.txt"))
            .unwrap();
        let said = read_source(root, std::path::Path::new("ours.txt"), 1024)
            .expect_err("a link is not a source file");
        assert!(said.to_string().contains("symbolic link"), "{said}");

        // And a link at a directory on the way, with a real file behind it.
        std::os::unix::fs::symlink(outside.path(), root.join("lists")).unwrap();
        let said = read_source(root, std::path::Path::new("lists/secret.txt"), 1024)
            .expect_err("a link on the way out is not a way out");
        assert!(said.to_string().contains("symbolic link"), "{said}");

        // A real file inside the root still reads.
        std::fs::create_dir(root.join("real")).unwrap();
        std::fs::write(root.join("real/ours.txt"), "ads.example.com\n").unwrap();
        assert_eq!(
            read_source(root, std::path::Path::new("real/ours.txt"), 1024).unwrap(),
            b"ads.example.com\n".to_vec()
        );
    }

    /// A named pipe is not a source file, and asking for one does not wait for a writer.
    ///
    /// The final step is opened with `O_NONBLOCK` for this: without it, `open` on a pipe with
    /// no writer waits, and the refresh task waits with it. The check that follows is what
    /// refuses it. Found by review, which asked what happens with a FIFO.
    #[cfg(unix)]
    #[test]
    fn a_named_pipe_is_not_a_source() {
        let dir = tempfile::tempdir().unwrap();
        // `mkfifo` the command, because rustix does not offer `mkfifoat` on Apple platforms
        // and this test runs on both.
        let made = std::process::Command::new("mkfifo")
            .arg(dir.path().join("pipe.txt"))
            .status()
            .expect("mkfifo runs on every Unix");
        assert!(made.success(), "mkfifo said {made}");

        let said = read_source(dir.path(), std::path::Path::new("pipe.txt"), 1024)
            .expect_err("a pipe is not a file of names");
        assert!(said.to_string().contains("not a regular file"), "{said}");
    }

    /// A path that names the directory it is already in reads the file.
    ///
    /// `config` accepts `./ours.txt`, so this has to as well. Refusing it made a revision that
    /// commits and then loads nothing. Found by review.
    #[test]
    fn a_path_that_names_this_directory_is_read() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ours.txt"), "ads.example.com\n").unwrap();
        assert_eq!(
            read_source(dir.path(), std::path::Path::new("./ours.txt"), 1024).unwrap(),
            b"ads.example.com\n".to_vec()
        );

        std::fs::create_dir(dir.path().join("lists")).unwrap();
        std::fs::write(dir.path().join("lists/theirs.txt"), "more.example.net\n").unwrap();
        assert_eq!(
            read_source(dir.path(), std::path::Path::new("lists/./theirs.txt"), 1024).unwrap(),
            b"more.example.net\n".to_vec()
        );
    }

    /// A hard link to a file outside the root is read, which is the limit this walk has.
    ///
    /// Stated as a test rather than only as a comment, because a reader who believes the walk
    /// stops everything is a reader who puts the config root somewhere shared. A hard link is
    /// the file itself under a second name, so no walk of the path can tell.
    #[cfg(unix)]
    #[test]
    fn a_hard_link_into_the_root_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("outside.txt");
        std::fs::write(&target, "ads.example.com\n").unwrap();
        std::fs::hard_link(&target, dir.path().join("ours.txt")).unwrap();

        assert_eq!(
            read_source(dir.path(), std::path::Path::new("ours.txt"), 1024).unwrap(),
            b"ads.example.com\n".to_vec(),
            "a hard link is the file, and the walk cannot see a second name for it"
        );
    }

    /// The interval a source is read at, and the order the three numbers decide it in.
    #[test]
    fn the_interval_follows_the_source_then_the_file_then_the_publisher() {
        let file = |hours: u32, floor: u32| {
            let raw = config::raw::Blocking {
                refresh_hours: Some(hours),
                min_refresh_minutes: Some(floor),
                ..config::raw::Blocking::default()
            };
            config::blocking::Blocking::validate(raw, std::path::Path::new("blocking.toml"))
                .expect("a checked file")
        };
        let source = |refresh: Option<u32>| {
            let raw = config::raw::Blocking {
                source: Some(vec![config::raw::Source {
                    id: Some(String::from("ours")),
                    url: Some(String::from("https://lists.example.com/l.txt")),
                    refresh_hours: refresh,
                    ..config::raw::Source::default()
                }]),
                ..config::raw::Blocking::default()
            };
            config::blocking::Blocking::validate(raw, std::path::Path::new("blocking.toml"))
                .expect("a checked file")
                .sources()
                .first()
                .expect("the source")
                .clone()
        };

        let day = file(24, 60);
        let plain = source(None);

        // Nothing declared: the file's own number.
        assert_eq!(
            interval_for(&plain, &day, None),
            Duration::from_secs(24 * 60 * 60)
        );

        // A publisher asking for less shortens it.
        assert_eq!(
            interval_for(&plain, &day, Some(8 * 60)),
            Duration::from_secs(8 * 60 * 60),
            "eight hours, as HaGeZi declares"
        );

        // A publisher asking for more changes nothing. The file is what this machine can afford.
        assert_eq!(
            interval_for(&plain, &day, Some(72 * 60)),
            Duration::from_secs(24 * 60 * 60)
        );

        // And never below the floor: a list declaring five minutes is read hourly.
        assert_eq!(
            interval_for(&plain, &day, Some(5)),
            Duration::from_secs(60 * 60),
            "the floor, which is what this machine can afford"
        );

        // A number on the source wins over both.
        let named = source(Some(3));
        assert_eq!(
            interval_for(&named, &day, Some(5)),
            Duration::from_secs(3 * 60 * 60),
            "an operator naming a number for one list"
        );
        assert_eq!(
            interval_for(&named, &day, None),
            Duration::from_secs(3 * 60 * 60)
        );
    }

    /// The files of a source that left the configuration go, and the others stay.
    ///
    /// What is on disk decides, so a source removed while the server was stopped is noticed by the
    /// first pass after it. The first version asked this process's own memory and left those files
    /// for ever. Found by running it.
    #[test]
    fn the_files_of_a_source_that_left_go() {
        let dir = tempfile::tempdir().unwrap();
        let write = |id: &str| {
            let id = blocklist::SourceId::new(id).unwrap();
            let paths = store::Paths::of(dir.path(), &id);
            std::fs::create_dir_all(paths.body.parent().unwrap()).unwrap();
            std::fs::write(&paths.body, b"ads.example.com\n").unwrap();
            std::fs::write(&paths.artifact, b"not really an artifact").unwrap();
            paths
        };
        let kept = write("kept");
        let left = write("left");
        // A file this server did not write, in the same directory.
        let stray = dir.path().join(store::DIRECTORY).join("notes.txt");
        std::fs::write(&stray, b"somebody's note").unwrap();

        let named = vec![blocklist::SourceId::new("kept").unwrap()];
        let gone = store::forget_unnamed(dir.path(), &named);
        assert_eq!(gone.len(), 1, "{gone:?}");
        assert_eq!(gone[0].as_str(), "left");
        assert!(!left.body.exists());
        assert!(!left.artifact.exists());
        assert!(kept.body.exists(), "the source the configuration names");
        assert!(kept.artifact.exists());
        assert!(
            stray.exists(),
            "a file this server did not write is not this function's business"
        );

        // Again, with nothing left over. A file that is already gone is not an error.
        assert!(store::forget_unnamed(dir.path(), &named).is_empty());
    }

    /// A link where the directory of blocklist files belongs stops the deletion.
    ///
    /// Deleting by path walks that path again for every file, so a link swapped in points the
    /// deletion at somebody else's directory. The open is `O_NOFOLLOW`, so there is nothing to
    /// point. Found by review.
    #[cfg(unix)]
    #[test]
    fn a_link_where_the_directory_belongs_deletes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        // Somebody else's directory, with a file named as one of ours.
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let theirs = elsewhere.join("left.bin");
        std::fs::write(&theirs, b"not ours").unwrap();
        std::os::unix::fs::symlink(&elsewhere, state.join(store::DIRECTORY)).unwrap();

        let gone = store::forget_unnamed(&state, &[]);
        assert!(gone.is_empty(), "{gone:?}");
        assert!(
            theirs.exists(),
            "a link is not a directory this server made"
        );
    }

    /// A source whose files did not all go is not reported as forgotten.
    ///
    /// The next pass tries again. Reporting it as gone would log a deletion that did not happen,
    /// and the file would still be there for the pass after it to find. Found by review.
    #[cfg(unix)]
    #[test]
    fn a_deletion_that_did_not_work_is_not_reported() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let id = blocklist::SourceId::new("left").unwrap();
        let paths = store::Paths::of(dir.path(), &id);
        let directory = paths.body.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(&paths.body, b"ads.example.com\n").unwrap();
        std::fs::write(&paths.artifact, b"not really an artifact").unwrap();
        // A directory nothing can be removed from.
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();

        let gone = store::forget_unnamed(dir.path(), &[]);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(gone.is_empty(), "{gone:?}");
        assert!(
            paths.body.exists(),
            "nothing was deleted, so nothing is gone"
        );
        assert!(paths.artifact.exists());
    }

    /// A deadline belongs to the settings it was set under.
    ///
    /// A URL edit, or a change to a setting the compiled bytes depend on, makes the source due now.
    /// Waiting a day to read the address somebody just fixed is what review found here.
    #[test]
    fn a_deadline_is_only_good_for_the_source_it_was_set_for() {
        let of = |url: &str, subtree: bool| {
            let raw = config::raw::Blocking {
                source: Some(vec![config::raw::Source {
                    id: Some(String::from("ours")),
                    url: Some(String::from(url)),
                    subtree: Some(subtree),
                    ..config::raw::Source::default()
                }]),
                ..config::raw::Blocking::default()
            };
            config::blocking::Blocking::validate(raw, std::path::Path::new("blocking.toml"))
                .expect("a checked file")
                .sources()
                .first()
                .expect("the source")
                .clone()
        };

        let before = of("https://lists.example.com/one.txt", true);
        let deadline = NextRead {
            at: tokio::time::Instant::now() + Duration::from_secs(3600),
            inputs: before.inputs(),
            origin: before.origin().clone(),
            limits: gate::Limits::published(),
            private: before.private(),
            list_digest: before.list_digest(),
            unread_in: None,
        };
        let same = gate::Limits::published();
        assert!(deadline.stands_for(&before, same));
        assert!(
            !deadline.stands_for(&of("https://lists.example.com/two.txt", true), same),
            "a URL somebody fixed is read now rather than tomorrow"
        );
        assert!(
            !deadline.stands_for(&of("https://lists.example.com/one.txt", false), same),
            "a compile setting that changed empties the source until it is read again"
        );
        // So does a change of the action, which the fingerprint holds for an allow source.
        let allow = config::blocking::Blocking::validate(
            config::raw::Blocking {
                source: Some(vec![config::raw::Source {
                    id: Some(String::from("ours")),
                    url: Some(String::from("https://lists.example.com/one.txt")),
                    action: Some(String::from("allow")),
                    ..config::raw::Source::default()
                }]),
                ..config::raw::Blocking::default()
            },
            std::path::Path::new("blocking.toml"),
        )
        .expect("a checked file");
        assert!(
            !deadline.stands_for(&allow.sources()[0], same),
            "a source turned to allow waits for its old deadline"
        );
        // A threshold an operator just changed is read now as well. They are fixing a refusal they
        // read a minute ago, and a day is not an answer to that. Found by review.
        assert!(
            !deadline.stands_for(
                &before,
                gate::Limits {
                    rules: 40,
                    ..gate::Limits::published()
                }
            ),
            "a floor somebody lowered is tried now"
        );
    }

    /// A refresh somebody asks for, and an accept of the body the continuity gate refused.
    ///
    /// A `path` source, so the whole pass runs with no origin to answer: what this measures is the
    /// refusals a caller meets and the publish an accept makes, which is what the two routes are.
    #[tokio::test]
    async fn a_refresh_somebody_asks_for_reads_one_source() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        let names = |count: usize| -> Vec<u8> {
            (0..count)
                .flat_map(|at| format!("ads{at}.example.com\n").into_bytes())
                .collect()
        };
        let list = root.join("blocklists/ours.txt");
        std::fs::write(&list, names(200)).unwrap();
        std::fs::write(
            root.join("blocking.toml"),
            "[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n",
        )
        .unwrap();

        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root.clone()),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        let (live, manager) = running(&roots);
        let id = live.snapshot().blocking.sources()[0].id().clone();
        let held = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        let reported = Arc::new(ArcSwap::from_pointee(record::Records::new()));
        let passing = Arc::new(Passing::new());
        let refresher = Arc::new(Refresher::new(
            Arc::clone(&live),
            Arc::clone(&manager),
            None,
            Arc::clone(&held),
            Arc::clone(&reported),
            Arc::clone(&passing),
            Password::default(),
        ));

        // A source nobody configured.
        let unknown = blocklist::SourceId::new("nothing").unwrap();
        assert!(matches!(
            refresher.one(&unknown, None).await,
            Refreshed::Unknown
        ));

        // The first read publishes what the file holds.
        let ran = refresher.one(&id, None).await;
        let Refreshed::Ran(attempt) = ran else {
            panic!("the first pass did not run: {ran:?}");
        };
        assert_eq!(attempt.state, record::State::Read);
        assert_eq!(held.load().len(), 1, "the set is serving");

        // Nothing was refused, so there is nothing to accept.
        let body = blocklist::Checksum::new([1u8; 32]);
        assert!(matches!(
            refresher.one(&id, Some(body)).await,
            Refreshed::NothingRefused
        ));

        // A body that keeps a quarter of the names is refused by the continuity gate.
        let quarter = String::from_utf8(names(50)).unwrap();
        revised(&manager, &[("blocklists/ours.txt", &quarter)]);
        let ran = refresher.one(&id, None).await;
        let Refreshed::Ran(attempt) = ran else {
            panic!("the second pass did not run: {ran:?}");
        };
        assert_eq!(attempt.state, record::State::Refused);
        assert!(
            matches!(attempt.problem, Some(gate::Refusal::Shrank { .. })),
            "{:?}",
            attempt.problem
        );
        let refused = attempt.refused.expect("the body it refused");

        // A checksum that is not the refused body is refused, and the answer names the one it holds.
        let ran = refresher
            .one(&id, Some(blocklist::Checksum::new([2u8; 32])))
            .await;
        let Refreshed::NotThatBody { refused: holding } = ran else {
            panic!("a body nobody looked at was accepted: {ran:?}");
        };
        assert_eq!(*holding, refused);

        // And the body the record names is published, with the continuity gate passed and nothing
        // else turned off.
        let ran = refresher.one(&id, Some(refused)).await;
        let Refreshed::Ran(attempt) = ran else {
            panic!("the accept did not run: {ran:?}");
        };
        assert_eq!(attempt.state, record::State::Read);
        let serving = held.load();
        let compiled = serving.sets().next().expect("the set");
        assert_eq!(compiled.rules.block_rules(), 50, "the accepted body");
        drop(serving);

        // And a second accept has nothing to accept: the record holds no refused body now.
        assert!(matches!(
            refresher.one(&id, Some(refused)).await,
            Refreshed::NothingRefused
        ));

        // While a pass is held, a refresh is refused rather than queued.
        let sweeping = passing.hold().await.expect("the pass");
        assert!(matches!(refresher.one(&id, None).await, Refreshed::Busy));
        drop(sweeping);
    }

    /// One pass at a time: a second one is refused rather than run beside the first.
    ///
    /// A refresh somebody asks for during a sweep gets the refusal, and the honest reason is that a
    /// pass is running and it is doing what they asked.
    #[tokio::test]
    async fn a_second_pass_is_refused_while_one_runs() {
        let passing = Arc::new(Passing::new());
        let sweeping = passing.hold().await.expect("the pass");
        assert!(
            passing.try_hold().is_none(),
            "two passes over the sources at once"
        );

        drop(sweeping);
        let asked = passing.try_hold().expect("the pass, now that it is free");
        assert!(
            passing.try_hold().is_none(),
            "and the one who took it holds it"
        );
        drop(asked);
    }

    /// The jitter is inside the tenth it promises.
    #[test]
    fn the_interval_carries_jitter_and_no_more() {
        for waiting in [INTERVAL, RETRY] {
            let waited = next(waiting);
            assert!(waited >= waiting, "{waited:?}");
            assert!(waited <= waiting + waiting / JITTER, "{waited:?}");
        }
    }

    /// A config root, a state root and a refresher over them, for the tests of a run of every source.
    struct Bench {
        _dir: tempfile::TempDir,
        manager: Arc<config::ConfigManager>,
        live: Arc<Live>,
        held: Arc<ArcSwap<Sources>>,
        reported: Arc<ArcSwap<record::Records>>,
        passing: Arc<Passing>,
        refresher: Arc<Refresher>,
    }

    /// A body of `count` names that start with `prefix`, enough for every gate of a new source.
    fn names(prefix: &str, count: usize) -> Vec<u8> {
        (0..count)
            .flat_map(|at| format!("{prefix}{at}.example.com\n").into_bytes())
            .collect()
    }

    /// The text of a source that reads `blocklists/<id>.txt`.
    fn path_source(id: &str) -> String {
        format!("[[source]]\nid = \"{id}\"\npath = \"blocklists/{id}.txt\"\n")
    }

    /// The text of a source that reads `path` of `origin`.
    fn url_source(id: &str, origin: &crate::fetch::tests::Origin, path: &str) -> String {
        format!(
            "[[source]]\nid = \"{id}\"\nurl = \"{}\"\n",
            origin.url(path)
        )
    }

    impl Bench {
        fn new(text: &str, fetcher: Option<Fetcher>) -> Self {
            Self::with_node(text, fetcher, "", Password::default())
        }

        /// A bench whose `node.toml` is `node`, so its fetches leave by the routes of its proxy
        /// settings, with `password`.
        fn with_node(text: &str, fetcher: Option<Fetcher>, node: &str, password: Password) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("config");
            std::fs::create_dir_all(root.join("blocklists")).unwrap();
            let decided = |at: std::path::PathBuf| config::Decided {
                path: at,
                source: config::Source::Flag,
            };
            let roots = Roots {
                config: decided(root.clone()),
                state: decided(dir.path().join("state")),
                runtime: decided(dir.path().join("run")),
            };
            std::fs::write(root.join("blocking.toml"), text).unwrap();
            std::fs::write(root.join("node.toml"), node).unwrap();
            let (live, manager) = running(&roots);
            let held = Arc::new(ArcSwap::from_pointee(Sources::empty()));
            let reported = Arc::new(ArcSwap::from_pointee(record::Records::new()));
            let passing = Arc::new(Passing::new());
            let refresher = Arc::new(Refresher::new(
                Arc::clone(&live),
                Arc::clone(&manager),
                fetcher,
                Arc::clone(&held),
                Arc::clone(&reported),
                Arc::clone(&passing),
                password,
            ));
            Self {
                _dir: dir,
                manager,
                live,
                held,
                reported,
                passing,
                refresher,
            }
        }

        /// A revision with `body` as the list file of `id`.
        fn list(&self, id: &str, body: &[u8]) {
            let body = String::from_utf8(body.to_vec()).unwrap();
            revised(&self.manager, &[(&format!("blocklists/{id}.txt"), &body)]);
        }

        /// A revision with `text` as its `blocking.toml`.
        fn publish(&self, text: &str) {
            revised(&self.manager, &[("blocking.toml", text)]);
        }

        fn id(id: &str) -> blocklist::SourceId {
            blocklist::SourceId::new(id).unwrap()
        }

        /// The record of `id`, once a pass wrote one, within ten seconds.
        async fn recorded(&self, id: &str) -> record::Attempt {
            let id = Self::id(id);
            let found = async {
                loop {
                    if let Some(attempt) = self.reported.load().get(&id) {
                        return attempt.clone();
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), found)
                .await
                .expect("no pass recorded the source")
        }

        /// Whether the set that serves `id` blocks `name`.
        fn blocks(&self, id: &str, name: &str) -> bool {
            let key = blocklist::Key::new(name.split('.').map(str::as_bytes)).expect("a key");
            self.held.load().sets().any(|set| {
                set.id == Self::id(id)
                    && matches!(set.decide(&key), blocklist::Decision::Blocked(_))
            })
        }

        /// When the timer reads `id` next, as a route of the running revision asks for it.
        fn next_at(&self, id: &str) -> Option<i64> {
            let snapshot = self.live.snapshot();
            let source = snapshot
                .blocking
                .sources()
                .iter()
                .find(|source| source.id().as_str() == id)?;
            self.refresher
                .next_reads()
                .next_at(source, &snapshot.blocking)
        }

        /// The monotonic deadline of `id` that the sweep last published, whatever it stands for.
        fn deadline(&self, id: &str) -> Option<tokio::time::Instant> {
            let next = self.refresher.next_reads();
            next.0.get(&Self::id(id)).map(|next| next.at)
        }

        /// Wait until `done` holds, within ten seconds.
        async fn until(&self, done: impl Fn(&Self) -> bool) {
            let waited = async {
                while !done(self) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), waited)
                .await
                .expect("waited ten seconds");
        }

        /// Wait until the timer waits in the queue of the pass `count` times in all.
        async fn queued(&self, count: usize) {
            let mut queued = self.passing.queued.subscribe();
            let _ = queued.wait_for(|seen| *seen >= count).await;
        }
    }

    /// The outcome of each source of a run, by id, as a short word a test can compare.
    fn outcomes(ran: &RefreshedAll) -> Vec<(String, &'static str)> {
        let RefreshedAll::Ran(sources) = ran else {
            panic!("the run did not run: {ran:?}");
        };
        sources
            .iter()
            .map(|each| {
                let word = match &each.outcome {
                    SourceRefreshed::Ran(_) => "ran",
                    SourceRefreshed::Superseded => "superseded",
                    SourceRefreshed::Removed => "removed",
                };
                (String::from(each.id.as_str()), word)
            })
            .collect()
    }

    fn attempt_of_run<'a>(ran: &'a RefreshedAll, id: &str) -> &'a record::Attempt {
        let RefreshedAll::Ran(sources) = ran else {
            panic!("the run did not run: {ran:?}");
        };
        match sources.iter().find(|each| each.id.as_str() == id) {
            Some(SourceRefresh {
                outcome: SourceRefreshed::Ran(attempt),
                ..
            }) => attempt,
            other => panic!("{id} did not run: {other:?}"),
        }
    }

    /// A run of every source holds the pass from its first source to its last.
    ///
    /// A refresh of one source and a second run are refused while it runs, and a timer that waits
    /// for it does not get in between two sources: its own fetch is held shut, so a run that let it
    /// in would never answer. Two sources with the same body are named as such, as a sweep names them.
    #[tokio::test]
    async fn a_refresh_of_every_source_holds_the_pass_for_the_whole_run() {
        let first = Arc::new(tokio::sync::Semaphore::new(0));
        let timer = Arc::new(tokio::sync::Semaphore::new(0));
        let origin = crate::fetch::tests::Origin::start(vec![
            crate::fetch::tests::Canned::ok(&names("a", 200)).after(&first),
            crate::fetch::tests::Canned::ok(&names("a", 200)).after(&timer),
        ])
        .await;
        let text = format!(
            "{}{}{}",
            url_source("a", &origin, "/a"),
            path_source("b"),
            path_source("c")
        );
        let bench = Bench::new(&text, Some(origin.fetcher()));
        bench.list("b", &names("b", 200));
        bench.list("c", &names("b", 200));

        let refresher = Arc::clone(&bench.refresher);
        let run = tokio::spawn(async move { refresher.all().await });
        origin.arrivals(1).await;
        assert!(matches!(
            bench.refresher.one(&Bench::id("b"), None).await,
            Refreshed::Busy
        ));
        assert!(matches!(bench.refresher.all().await, RefreshedAll::Busy));
        assert!(bench.passing.try_hold().is_none());

        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        bench.queued(1).await;
        first.add_permits(1);
        let ran = tokio::time::timeout(Duration::from_secs(30), run)
            .await
            .expect("the run answered while the timer's fetch was held")
            .unwrap();
        assert_eq!(
            outcomes(&ran),
            [
                (String::from("a"), "ran"),
                (String::from("b"), "ran"),
                (String::from("c"), "ran"),
            ]
        );
        assert_eq!(attempt_of_run(&ran, "a").state, record::State::Read);
        assert_eq!(attempt_of_run(&ran, "b").duplicate_of, None);
        assert_eq!(attempt_of_run(&ran, "c").duplicate_of, Some(Bench::id("b")));
        assert_eq!(origin.requests().len(), 1, "the timer swept during the run");

        // And the timer has the pass next.
        origin.arrivals(2).await;
        timer.add_permits(1);
        drop(bench.passing.hold().await);
        sweeping.abort();
    }

    /// Each source of a run answers for itself: superseded, run under its new settings, removed.
    ///
    /// The first run is held at its first source while a revision moves `a` to a new address,
    /// moves `b` to a new address, drops `c` and adds `e`. The second run is held at `a` while a
    /// revision drops it, which is removed rather than superseded.
    #[tokio::test]
    async fn each_source_of_a_run_gets_its_own_outcome() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let origin = crate::fetch::tests::Origin::start(vec![
            crate::fetch::tests::Canned::ok(&names("a", 200)).after(&gate),
            crate::fetch::tests::Canned::ok(&names("b", 200)),
            crate::fetch::tests::Canned::ok(&names("a", 200)).after(&gate),
            crate::fetch::tests::Canned::ok(&names("b", 200)),
        ])
        .await;
        let first = format!(
            "{}{}{}{}",
            url_source("a", &origin, "/a"),
            url_source("b", &origin, "/b-old"),
            path_source("c"),
            path_source("p"),
        );
        let bench = Bench::new(&first, Some(origin.fetcher()));
        bench.list("c", &names("c", 200));
        bench.list("e", &names("e", 200));
        // `p` has no file, so its pass fails, and the run goes on after it.

        let refresher = Arc::clone(&bench.refresher);
        let run = tokio::spawn(async move { refresher.all().await });
        origin.arrivals(1).await;
        let second = format!(
            "{}{}{}{}",
            url_source("a", &origin, "/a2"),
            url_source("b", &origin, "/b-new"),
            path_source("p"),
            path_source("e"),
        );
        bench.publish(&second);
        gate.add_permits(1);
        let ran = run.await.unwrap();
        assert_eq!(
            outcomes(&ran),
            [
                (String::from("a"), "superseded"),
                (String::from("b"), "ran"),
                (String::from("c"), "removed"),
                (String::from("p"), "ran"),
            ]
        );
        assert_eq!(attempt_of_run(&ran, "b").state, record::State::Read);
        assert_eq!(attempt_of_run(&ran, "p").state, record::State::Unreachable);
        let absent = attempt_of_run(&ran, "p")
            .unreachable
            .as_deref()
            .unwrap_or_default();
        assert!(
            absent.starts_with("revision ")
                && absent.ends_with(" holds no file at blocklists/p.txt"),
            "{absent}"
        );
        let targets: Vec<String> = origin
            .requests()
            .into_iter()
            .map(|seen| seen.target)
            .collect();
        assert_eq!(targets, ["/a", "/b-new"]);
        assert_eq!(bench.held.load().len(), 1, "only b serves");
        assert!(bench.reported.load().get(&Bench::id("a")).is_none());

        // A source that leaves during its own pass is removed, which is the control of `a` above.
        let refresher = Arc::clone(&bench.refresher);
        let run = tokio::spawn(async move { refresher.all().await });
        origin.arrivals(3).await;
        let third = format!(
            "{}{}{}",
            url_source("b", &origin, "/b-new"),
            path_source("p"),
            path_source("e"),
        );
        bench.publish(&third);
        gate.add_permits(1);
        let ran = run.await.unwrap();
        assert_eq!(
            outcomes(&ran),
            [
                (String::from("a"), "removed"),
                (String::from("b"), "ran"),
                (String::from("p"), "ran"),
                (String::from("e"), "ran"),
            ]
        );
    }

    /// A caller that goes away does not end the run, and the pass stays held until the run ends.
    #[tokio::test]
    async fn a_run_goes_on_when_its_caller_goes_away() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let origin = crate::fetch::tests::Origin::start(vec![
            crate::fetch::tests::Canned::ok(&names("a", 200)).after(&gate),
        ])
        .await;
        let text = format!("{}{}", url_source("a", &origin, "/a"), path_source("b"));
        let bench = Bench::new(&text, Some(origin.fetcher()));
        bench.list("b", &names("b", 200));

        let refresher = Arc::clone(&bench.refresher);
        let caller = tokio::spawn(async move { refresher.all().await });
        origin.arrivals(1).await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert!(matches!(
            bench.refresher.one(&Bench::id("b"), None).await,
            Refreshed::Busy
        ));

        gate.add_permits(1);
        drop(bench.passing.hold().await);
        let records = bench.reported.load();
        assert!(records.get(&Bench::id("a")).is_some(), "the run read a");
        assert!(records.get(&Bench::id("b")).is_some(), "and went on to b");
        drop(records);
        assert!(matches!(
            bench.refresher.one(&Bench::id("b"), None).await,
            Refreshed::Ran(_)
        ));
    }

    /// A pass that panics ends the run with `Failed`, and a timer that waits for the pass gets it.
    ///
    /// The timer is in the queue before the panic, and its fetch is how the test sees it sweep.
    #[tokio::test]
    async fn a_run_whose_pass_panics_answers_failed_and_frees_the_pass() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let origin = crate::fetch::tests::Origin::start(vec![
            crate::fetch::tests::Canned::ok(&names("a", 200)),
            crate::fetch::tests::Canned::ok(&names("a", 200)).after(&gate),
            crate::fetch::tests::Canned::ok(&names("a", 200)),
        ])
        .await;
        let text = format!("{}{}", url_source("a", &origin, "/a"), path_source("b"));
        let bench = Bench::new(&text, Some(origin.fetcher()));
        bench.list("b", &names("b", 200));

        // The control: the same run with no panic.
        assert_eq!(outcomes(&bench.refresher.all().await).len(), 2);

        bench.refresher.panic_at.set(Bench::id("b")).unwrap();
        let refresher = Arc::clone(&bench.refresher);
        let run = tokio::spawn(async move { refresher.all().await });
        origin.arrivals(2).await;
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        bench.queued(1).await;
        gate.add_permits(1);
        assert!(matches!(run.await.unwrap(), RefreshedAll::Failed));
        tokio::time::timeout(Duration::from_secs(30), origin.arrivals(3))
            .await
            .expect("the timer never had the pass after the panic");
        sweeping.abort();
    }

    /// A timer that waits for a refresh gets the pass when it ends, and sweeps the revision after it.
    ///
    /// The timer is in the queue before the refresh ends, so a refresh asked for right after is
    /// refused: the permit goes to the queue rather than to whoever asks next. And the sweep reads
    /// the sources once it has the pass: it does not read `x`, which a revision dropped while it
    /// waited, and it reads `y`, which that revision added.
    #[tokio::test]
    async fn a_timer_that_waits_for_a_run_sweeps_the_revision_after_it() {
        let first = Arc::new(tokio::sync::Semaphore::new(0));
        let timer = Arc::new(tokio::sync::Semaphore::new(0));
        let origin = crate::fetch::tests::Origin::start(vec![
            crate::fetch::tests::Canned::ok(&names("a", 200)).after(&first),
            crate::fetch::tests::Canned::ok(&names("a", 200)).after(&timer),
        ])
        .await;
        let before = format!(
            "{}{}",
            url_source("a", &origin, "/a"),
            url_source("x", &origin, "/x")
        );
        let bench = Bench::new(&before, Some(origin.fetcher()));
        bench.list("y", &names("y", 200));

        let refresher = Arc::clone(&bench.refresher);
        let run = tokio::spawn(async move { refresher.one(&Bench::id("a"), None).await });
        origin.arrivals(1).await;
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        bench.queued(1).await;
        let after = format!("{}{}", url_source("a", &origin, "/a"), path_source("y"));
        bench.publish(&after);
        first.add_permits(1);
        let ran = run.await.unwrap();
        assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
        assert!(matches!(
            bench.refresher.one(&Bench::id("a"), None).await,
            Refreshed::Busy
        ));
        assert!(matches!(bench.refresher.all().await, RefreshedAll::Busy));

        origin.arrivals(2).await;
        timer.add_permits(1);
        drop(bench.passing.hold().await);
        let targets: Vec<String> = origin
            .requests()
            .into_iter()
            .map(|seen| seen.target)
            .collect();
        assert_eq!(targets, ["/a", "/a"], "the timer read x");
        let records = bench.reported.load();
        assert!(
            records.get(&Bench::id("y")).is_some(),
            "the timer did not read y"
        );
        assert!(records.get(&Bench::id("x")).is_none());
        drop(records);
        assert_eq!(bench.held.load().len(), 2, "a and y serve");
        sweeping.abort();
    }

    /// An upload whose projection is late. One revision replaces the file of `a`
    /// and adds `up` with its file, and the checkout keeps the old file of `a` and lacks the file of
    /// `up`, as before the projection runs. The pass that the revision wakes serves the new names
    /// of both, with no `unreachable`: it reads the generation, and the deadline of `a` stands for
    /// its old file. Break: read the checkout, or leave `list_digest` out of the deadline.
    #[tokio::test]
    async fn an_upload_serves_the_file_of_its_revision_before_the_projection() {
        let bench = Bench::new(&path_source("a"), None);
        bench.list("a", &names("a", 200));
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        assert_eq!(bench.recorded("a").await.state, record::State::Read);
        assert!(!bench.blocks("a", "b7.example.com"));

        // The sweep waits while the revision lands and the checkout goes back.
        let held = bench.passing.hold().await.expect("the pass");
        let checkout = bench.manager.roots().config.path.clone();
        let text = format!("{}{}", path_source("a"), path_source("up"));
        let (newer, older) = ([names("a", 200), names("b", 20)].concat(), names("a", 200));
        revised(
            &bench.manager,
            &[
                ("blocking.toml", &text),
                ("blocklists/a.txt", std::str::from_utf8(&newer).unwrap()),
                (
                    "blocklists/up.txt",
                    std::str::from_utf8(&names("up", 200)).unwrap(),
                ),
            ],
        );
        std::fs::write(checkout.join("blocklists/a.txt"), &older).unwrap();
        std::fs::remove_file(checkout.join("blocklists/up.txt")).unwrap();
        drop(held);

        let up = bench.recorded("up").await;
        assert_eq!(up.state, record::State::Read, "{up:?}");
        assert!(bench.blocks("up", "up7.example.com"));
        assert_eq!(bench.recorded("a").await.state, record::State::Read);
        assert!(
            bench.blocks("a", "b7.example.com"),
            "the file of the revision did not serve"
        );
        sweeping.abort();
    }

    /// A hand edit of the checkout that no revision takes, as after the watcher refuses it, is not
    /// served: a pass reads the file of the revision. Break: read the checkout.
    #[tokio::test]
    async fn a_hand_edit_that_no_revision_took_is_not_served() {
        let bench = Bench::new(&path_source("a"), None);
        bench.list("a", &names("a", 200));
        let checkout = bench.manager.roots().config.path.join("blocklists/a.txt");
        std::fs::write(&checkout, names("f", 200)).unwrap();
        let ran = bench.refresher.one(&Bench::id("a"), None).await;
        assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
        assert!(bench.blocks("a", "a7.example.com"));
        assert!(!bench.blocks("a", "f7.example.com"), "the hand edit served");
    }

    /// A pass held in the middle while a revision changes the list file alone:
    /// it read the file of its revision, so it publishes nothing and writes no record, and its
    /// caller hears that the configuration moved. The sweep holds to the same rule, which is one
    /// function. Break: leave `list_digest` out of `names_as_read`.
    #[tokio::test]
    async fn a_pass_over_a_file_that_a_revision_replaced_publishes_nothing() {
        let bench = Bench::new(&path_source("a"), None);
        bench.list("a", &names("a", 200));
        let (entered, gate) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        bench
            .refresher
            .wait_at(Bench::id("a"), Arc::clone(&entered), Arc::clone(&gate));
        let refresher = Arc::clone(&bench.refresher);
        let ran = tokio::spawn(async move { refresher.one(&Bench::id("a"), None).await });
        drop(entered.acquire().await.expect("the pass waits"));
        bench.list("a", &names("b", 200));
        gate.add_permits(1);
        let ran = ran.await.unwrap();
        assert!(matches!(ran, Refreshed::Superseded), "{ran:?}");
        assert!(
            bench.held.load().is_empty(),
            "the file of the revision before published"
        );
        assert!(bench.reported.load().get(&Bench::id("a")).is_none());

        // A later revision that keeps the file still names the source as the pass read it.
        let snapshot = bench.live.snapshot();
        let source = &snapshot.blocking.sources()[0];
        let limits = snapshot.blocking.limits_for(source);
        bench.publish(&format!("{}refresh_hours = 12\n", path_source("a")));
        assert!(names_as_read(&bench.live.snapshot(), source, limits));
        drop(snapshot);
    }

    /// A pass of the sweep held while a revision changes the list file alone (reviews LA-C-001
    /// and AB-P-001): it reads the file of its own revision, so it publishes nothing and writes no
    /// record, and the next sweep serves the new file. Break: the guard of the sweep without
    /// `list_digest`.
    #[tokio::test]
    async fn a_sweep_over_a_file_that_a_revision_replaced_publishes_nothing() {
        let bench = Bench::new(&path_source("a"), None);
        bench.list("a", &names("a", 200));
        let (entered, gate) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        let armed = (Bench::id("a"), Arc::clone(&entered), Arc::clone(&gate));
        bench.refresher.sweep_waits_at.set(armed).unwrap();
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        drop(entered.acquire().await.expect("the first sweep waits"));
        bench.list("a", &[names("a", 200), names("b", 20)].concat());
        gate.add_permits(1);

        // The next sweep at the hook: the pass of the first one is over.
        drop(entered.acquire().await.expect("the next sweep waits"));
        assert!(
            bench.held.load().is_empty(),
            "the file of the revision before published"
        );
        assert!(bench.reported.load().get(&Bench::id("a")).is_none());
        gate.add_permits(1);
        assert_eq!(bench.recorded("a").await.state, record::State::Read);
        assert!(bench.blocks("a", "b7.example.com"));
        sweeping.abort();
    }

    /// A list file of the revision past `max_source_bytes`, read whole: `TooLarge` with its exact
    /// size, nothing served and no pair written. Break: answer `TooLargeToRead`,
    /// or publish it.
    #[tokio::test]
    async fn a_list_file_past_the_bytes_of_its_source_is_refused_with_its_size() {
        let text = format!("{}max_source_bytes = 2048\n", path_source("a"));
        let bench = Bench::new(&text, None);
        let body = names("a", 200);
        bench.list("a", &body);
        let Refreshed::Ran(attempt) = bench.refresher.one(&Bench::id("a"), None).await else {
            panic!("the pass did not run");
        };
        assert_eq!(attempt.state, record::State::Refused);
        assert_eq!(
            attempt.problem,
            Some(gate::Refusal::TooLarge {
                bytes: body.len() as u64,
                limit: 2048,
            })
        );
        assert!(bench.held.load().is_empty());
        let state = &bench.manager.roots().state.path;
        let paths = store::Paths::of(state, &Bench::id("a"));
        assert!(
            !paths.artifact.exists() && !paths.body.exists(),
            "a pair was written"
        );
    }

    /// A list file of the running revision that does not read is a real error: the pass records
    /// `unreachable` with it. Break: take every read error for a stale generation.
    #[tokio::test]
    async fn a_damaged_list_file_of_the_running_revision_is_unreachable() {
        let bench = Bench::new(&path_source("a"), None);
        bench.list("a", &names("a", 200));
        let revision = current(&bench.manager);
        let file = bench
            .manager
            .generations()
            .directory(revision)
            .join("blocklists/a.txt");
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, names("x", 200)).unwrap();
        let Refreshed::Ran(attempt) = bench.refresher.one(&Bench::id("a"), None).await else {
            panic!("the pass did not run");
        };
        assert_eq!(attempt.state, record::State::Unreachable);
        let why = attempt.unreachable.as_deref().unwrap_or_default();
        assert!(why.contains("does not read"), "{why}");
        assert!(bench.held.load().is_empty());
    }

    /// A refresh somebody asked for, held while a revision lands and the generation it read its
    /// source under goes: it answers that the configuration moved, and writes no record (decision
    /// 259). Break: record the read error of a revision that no longer runs.
    #[tokio::test]
    async fn a_refresh_over_a_pruned_generation_is_superseded() {
        let bench = Bench::new(&path_source("a"), None);
        bench.list("a", &names("a", 200));
        let read = current(&bench.manager);
        let (entered, gate) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        bench
            .refresher
            .wait_at(Bench::id("a"), Arc::clone(&entered), Arc::clone(&gate));
        let refresher = Arc::clone(&bench.refresher);
        let ran = tokio::spawn(async move { refresher.one(&Bench::id("a"), None).await });
        drop(entered.acquire().await.expect("the pass waits"));
        revised(&bench.manager, &[("other.txt", "x\n")]);
        std::fs::remove_dir_all(bench.manager.generations().directory(read)).unwrap();
        gate.add_permits(1);
        let ran = ran.await.unwrap();
        assert!(matches!(ran, Refreshed::Superseded), "{ran:?}");
        assert!(bench.reported.load().get(&Bench::id("a")).is_none());

        // And the next refresh reads the file of the revision that runs.
        let ran = bench.refresher.one(&Bench::id("a"), None).await;
        assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
        assert!(bench.blocks("a", "a7.example.com"));
    }

    /// A prune of the generation of a long sweep, with the digest of the source the same (review
    /// AB-C-001, decision 259). The sweep is held at `u`, a revision lands that keeps the file of
    /// `p`, and the generation of the sweep goes. The pass over `p` writes no record and keeps no
    /// deadline, so the sweep of the revision that runs reads `p` again at once. Break: record the
    /// read error whatever the revision, or keep a deadline of the stale pass.
    #[tokio::test]
    async fn a_pass_over_a_pruned_generation_reads_again_under_the_revision_that_runs() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let origin = crate::fetch::tests::Origin::start(vec![
            crate::fetch::tests::Canned::ok(&names("u", 200)).after(&gate),
            crate::fetch::tests::Canned::ok(&names("u", 200)),
        ])
        .await;
        let text = format!("{}{}", url_source("u", &origin, "/u"), path_source("p"));
        let bench = Bench::new(&text, Some(origin.fetcher()));
        bench.list("p", &names("p", 200));
        let swept = current(&bench.manager);
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        origin.arrivals(1).await;

        // A revision that changes another file, and the prune of the generation of the sweep.
        let (later, blocking) = revised(&bench.manager, &[("other.txt", "x\n")]);
        assert_eq!(
            blocking.sources()[1].list_digest(),
            bench.manager.snapshot_of(swept).unwrap().blocking.sources()[1].list_digest()
        );
        std::fs::remove_dir_all(bench.manager.generations().directory(swept)).unwrap();

        // Next in the queue of the pass, so the sweep after this one waits for the look below.
        let passing = Arc::clone(&bench.passing);
        let (looked, look) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        let (seen, done) = (Arc::clone(&looked), Arc::clone(&look));
        let inspector = tokio::spawn(async move {
            let held = passing.hold().await;
            seen.add_permits(1);
            drop(done.acquire().await);
            drop(held);
        });
        bench.queued(1).await;
        gate.add_permits(1);
        drop(looked.acquire().await.expect("the look"));
        assert!(bench.reported.load().get(&Bench::id("u")).is_some());
        assert!(
            bench.reported.load().get(&Bench::id("p")).is_none(),
            "the stale pass wrote a record"
        );
        assert!(!bench.blocks("p", "p7.example.com"));
        look.add_permits(1);
        inspector.await.unwrap();

        let attempt = bench.recorded("p").await;
        assert_eq!(attempt.state, record::State::Read, "{attempt:?}");
        assert!(bench.blocks("p", "p7.example.com"));
        assert_eq!(current(&bench.manager), later);
        sweeping.abort();
    }

    /// A restart after a revision that changed the file, with a stored set of the old file: the old
    /// set does not serve, and the first pass serves the new file. Break: serve the stored set at
    /// the start, or read the old file in the pass.
    #[tokio::test]
    async fn a_restart_after_a_new_file_serves_the_new_file_and_not_the_stored_set() {
        let bench = Bench::new(&path_source("a"), None);
        bench.list("a", &names("a", 200));
        let ran = bench.refresher.one(&Bench::id("a"), None).await;
        assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
        assert!(!bench.blocks("a", "b7.example.com"));
        bench.list("a", &[names("a", 200), names("b", 20)].concat());

        // The restart: nothing serves, then the start loads, then the first sweep runs.
        let snapshot = bench.live.snapshot();
        let held = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        let loaded = load(&bench.manager, snapshot.revision, &snapshot.blocking, &held).await;
        assert!(loaded.is_empty(), "the stored set of the old file served");
        assert!(held.load().is_empty());
        let restarted = Bench {
            held: Arc::clone(&held),
            reported: Arc::new(ArcSwap::from_pointee(record::Records::new())),
            ..bench
        };
        let refresher = Arc::new(Refresher::new(
            Arc::clone(&restarted.live),
            Arc::clone(&restarted.manager),
            None,
            Arc::clone(&restarted.held),
            Arc::clone(&restarted.reported),
            Arc::new(Passing::new()),
            Password::default(),
        ));
        let sweeping = tokio::spawn(keep_current(refresher, loaded));
        // The record of the pass before the restart is on disk, so the set itself says when the
        // first sweep served.
        let serving = async {
            while !restarted.blocks("a", "b7.example.com") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("the first sweep did not serve the new file");
        sweeping.abort();
    }

    /// A deadline that is behind the clock gives no time, and one ahead of it gives the wall clock
    /// now plus what is left, rounded up. Break: drop the check of the monotonic
    /// clock in `NextReads::next_at`, or take the wall time from anything but the clock now.
    #[test]
    fn a_next_read_that_is_due_gives_no_time() {
        let blocking = config::blocking::Blocking::validate(
            config::raw::Blocking {
                source: Some(vec![config::raw::Source {
                    id: Some(String::from("ours")),
                    url: Some(String::from("https://lists.example.com/one.txt")),
                    ..config::raw::Source::default()
                }]),
                ..config::raw::Blocking::default()
            },
            std::path::Path::new("blocking.toml"),
        )
        .expect("a checked file");
        let source = &blocking.sources()[0];
        let at = |at: tokio::time::Instant| {
            let next = NextRead {
                at,
                inputs: source.inputs(),
                origin: source.origin().clone(),
                limits: blocking.limits_for(source),
                private: source.private(),
                list_digest: source.list_digest(),
                unread_in: None,
            };
            NextReads([(source.id().clone(), next)].into_iter().collect())
        };
        let now = tokio::time::Instant::now();
        assert_eq!(at(now).next_at(source, &blocking), None, "due now");
        let ahead = at(now + Duration::from_secs(3600));
        let before = unix_time();
        let shown = ahead.next_at(source, &blocking).expect("a time ahead");
        let after = unix_time();
        assert!(
            shown > before + 3599 && shown <= after + 3600,
            "{shown} from {before}..{after}"
        );
        // A fifth of a second left rounds up to the next second, never to the second now.
        let before = unix_time();
        let soon = at(tokio::time::Instant::now() + Duration::from_millis(200));
        let shown = soon.next_at(source, &blocking).expect("a time ahead");
        assert!(shown > before, "{shown} is in the past of {before}");
        assert_eq!(NextReads::default().next_at(source, &blocking), None);
    }

    /// The address of a host that refuses the connection, and the socket that holds its port of
    /// loopback: bound, and never listening, so each connect is refused. A listener dropped is no
    /// such port: a child of another test can hold a copy of it until its `exec`, which takes the
    /// connect. Keep the socket, under a name, while the source is read.
    ///
    /// Linux refuses a connect to such a socket. Another system can drop the SYN instead, so one
    /// connect here must be refused within a second, and the test fails at once where it is not.
    fn refusing() -> (tokio::net::TcpSocket, String) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let address = socket.local_addr().unwrap();
        let connected = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1));
        assert!(
            connected
                .as_ref()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionRefused),
            "a socket bound and never listening at {address} does not refuse a connect on this \
             system: {connected:?}"
        );
        (
            socket,
            format!("https://localhost:{}/list.txt", address.port()),
        )
    }

    /// `next_at` after the pass of `a`, while the sweep is held before `down`: the interval of the
    /// record from the wall clock, a tenth longer at most by the jitter. Then `down`, whose host
    /// refuses the connection, shows the half minute of the retry. Before the first pass there is
    /// none. Break: publish no deadline as the sweep sets it, or give the retry
    /// the interval.
    #[tokio::test]
    async fn the_next_read_is_the_deadline_of_the_sweep() {
        let origin = crate::fetch::tests::Origin::start(Vec::new()).await;
        let (_refusing, url) = refusing();
        let down = format!("[[source]]\nid = \"down\"\nurl = \"{url}\"\n");
        let text = format!("{}{down}", path_source("a"));
        let bench = Bench::new(&text, Some(origin.fetcher()));
        bench.list("a", &names("a", 200));
        assert_eq!(bench.next_at("a"), None, "a time before the first pass");
        let (entered, gate) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        bench
            .refresher
            .sweep_waits_at(Bench::id("down"), Arc::clone(&entered), Arc::clone(&gate));
        let before = unix_time();
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));

        // The sweep is parked before `down`, so the only publish behind it is the one of `a`.
        drop(entered.acquire().await.expect("the sweep waits at down"));
        let after = unix_time();
        let read = bench.reported.load()[&Bench::id("a")].clone();
        assert_eq!(read.state, record::State::Read);
        let every = i64::from(read.interval_minutes.expect("an interval")) * 60;
        let at = bench
            .next_at("a")
            .expect("a next read while the sweep is parked");
        assert!(
            at >= before + every && at <= after + every + every / 10 + 1,
            "{at} for {every} s from {before}..{after}"
        );
        assert_eq!(bench.next_at("down"), None, "a time before its first pass");

        gate.add_permits(1);
        let before = unix_time();
        let unread = bench.recorded("down").await;
        let after = unix_time();
        assert_eq!(unread.state, record::State::Unreachable, "{unread:?}");
        let retry = i64::try_from(RETRY.as_secs()).unwrap();
        let again = bench.next_at("down").expect("a retry");
        assert!(
            again >= before + retry && again <= after + retry + retry / 10 + 1,
            "{again} for the retry from {before}..{after}"
        );
        sweeping.abort();
    }

    /// The bench of a list `list.invalid` behind a fake SOCKS5 proxy, with the `node.toml` of
    /// `node` (its `{proxy}` the address of the proxy) and `password`: the origin over HTTPS, the
    /// proxy, and the fixture of lookups and sockets, which knows no name.
    async fn proxied_list(
        node: &str,
        password: crate::Password,
    ) -> (
        Bench,
        crate::fetch::tests::Origin,
        crate::fetch::tests::fakes::Proxy,
        Arc<crate::fetch::tests::fakes::Lookups>,
    ) {
        use crate::fetch::tests::fakes::{Act, Lookups, Proxy};
        let origin = crate::fetch::tests::Origin::start_named(
            "list.invalid",
            vec![crate::fetch::tests::Canned::ok(&names("a", 200))],
        )
        .await;
        let map = [("list.invalid", origin.address())];
        let proxy = Proxy::socks5(&map, Act::Tunnel, Some(("dns", "right"))).await;
        let fixture = Lookups::new(&[]);
        let text = format!(
            "[[source]]\nid = \"ours\"\nurl = \"{}\"\n",
            origin.url_at("list.invalid", "/l")
        );
        let node = node.replace("{proxy}", &proxy.address().to_string());
        let bench = Bench::with_node(
            &text,
            Some(origin.strict().with_net(fixture.net())),
            &node,
            password,
        );
        (bench, origin, proxy, fixture)
    }

    fn right() -> crate::Password {
        crate::Password::new(Some(outbound::Credential::Password(
            tadoru_core::Secret::new("right"),
        )))
    }

    /// A revision that goes in force while a pass reads the artifact of its source, after the
    /// check of the sweep and before the fetch, stops the fetch at its admission: the pass of the
    /// old revision fetches nothing, neither direct nor through a proxy, and the next pass goes
    /// through the proxy that the new revision names. Break: fetch with no
    /// check of the revision at the admission (the fixture is asked for the name, direct).
    #[tokio::test]
    async fn a_revision_during_the_read_of_the_artifact_stops_the_fetch() {
        use crate::fetch::tests::fakes::{Act, Lookups, Proxy};
        let origin = crate::fetch::tests::Origin::start_named(
            "list.invalid",
            vec![crate::fetch::tests::Canned::ok(&names("a", 200))],
        )
        .await;
        let map = [("list.invalid", origin.address())];
        let proxy = Proxy::socks5(&map, Act::Tunnel, None).await;
        let fixture = Lookups::new(&[]);
        let text = format!(
            "[[source]]\nid = \"overtaken\"\nurl = \"{}\"\n",
            origin.url_at("list.invalid", "/l")
        );
        let bench = Bench::with_node(
            &text,
            Some(origin.strict().with_net(fixture.net())),
            "",
            crate::Password::default(),
        );
        let id = Bench::id("overtaken");
        let manager = Arc::clone(&bench.manager);
        let node = format!("outbound_proxy = \"socks5://{}\"\n", proxy.address());
        AFTER_THE_ARTIFACT.lock().unwrap().push((
            id.clone(),
            Box::new(move || drop(revised(&manager, &[("node.toml", &node)]))),
        ));
        assert!(matches!(
            bench.refresher.one(&id, None).await,
            Refreshed::Superseded
        ));
        assert!(fixture.asked().is_empty(), "{:?}", fixture.asked());
        assert_eq!(proxy.sent().accepted, 0);
        assert!(matches!(
            bench.refresher.one(&id, None).await,
            Refreshed::Ran(_)
        ));
        assert_eq!(
            proxy.sent().connects,
            [format!("list.invalid:{}", origin.port())]
        );
        assert!(fixture.asked().is_empty(), "{:?}", fixture.asked());
    }

    /// Arm the hook after the artifact read of `id` to count the read, put a new revision in force,
    /// and arm itself again: revisions that keep overtaking every pass.
    fn churn(
        id: blocklist::SourceId,
        manager: Arc<config::ConfigManager>,
        reads: Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let again = (id.clone(), Arc::clone(&manager), Arc::clone(&reads));
        AFTER_THE_ARTIFACT.lock().unwrap().push((
            id,
            Box::new(move || {
                let n = again.2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(revised(
                    &again.1,
                    &[("node.toml", &format!("# churn {n}\n"))],
                ));
                churn(again.0, again.1, again.2);
            }),
        ));
    }

    /// Revisions that keep overtaking the pass over a source: the sweep reads its artifact once,
    /// the source waits the delay of a retry rather than being read again at each revision, no
    /// download starts, and the sweep, which does not spin, ends within a deadline at its stop.
    /// Break: give an overtaken source no deadline (it is read again at each
    /// revision).
    #[tokio::test]
    async fn revisions_that_keep_overtaking_a_pass_do_not_spin_the_sweep() {
        let (_refusing, url) = refusing();
        let text = format!("[[source]]\nid = \"churned\"\nurl = \"{url}\"\n");
        let origin = crate::fetch::tests::Origin::start(Vec::new()).await;
        let bench = Bench::new(&text, Some(origin.fetcher()));
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        churn(
            Bench::id("churned"),
            Arc::clone(&bench.manager),
            Arc::clone(&reads),
        );
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        tokio::time::timeout(Duration::from_secs(10), async {
            while reads.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the sweep read the artifact once");
        // A second of revisions, each of which wakes the sweep.
        for n in 0..20 {
            drop(revised(
                &bench.manager,
                &[("node.toml", &format!("# more {n}\n"))],
            ));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            reads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the sweep read it again"
        );
        assert!(
            bench.next_at("churned").is_some(),
            "no deadline for the source"
        );
        sweeping.abort();
        let ended = tokio::time::timeout(Duration::from_secs(5), sweeping).await;
        assert!(ended.is_ok(), "the sweep did not end at its stop");
        AFTER_THE_ARTIFACT
            .lock()
            .unwrap()
            .retain(|(id, _)| *id != Bench::id("churned"));
    }

    /// A sweep that a revision overtakes ends at its next source and starts again under the new
    /// snapshot: the sweep is held before its second source, `ours`, a revision adds the proxy,
    /// and `ours` then goes through the proxy, by its name, and this machine looks up nothing.
    /// Break: keep the way of the sweep for the
    /// sources after a revision (`ours` goes direct, and the fixture is asked for its name).
    #[tokio::test]
    async fn a_sweep_that_a_revision_overtakes_starts_again_under_its_routes() {
        use crate::fetch::tests::fakes::{Act, Lookups, Proxy};
        let origin = crate::fetch::tests::Origin::start_named(
            "list.invalid",
            vec![crate::fetch::tests::Canned::ok(&names("a", 200))],
        )
        .await;
        let map = [("list.invalid", origin.address())];
        let proxy = Proxy::socks5(&map, Act::Tunnel, None).await;
        let fixture = Lookups::new(&[]);
        let text = format!(
            "{}[[source]]\nid = \"ours\"\nurl = \"{}\"\n",
            path_source("a"),
            origin.url_at("list.invalid", "/l")
        );
        let bench = Bench::with_node(
            &text,
            Some(origin.strict().with_net(fixture.net())),
            "",
            crate::Password::default(),
        );
        bench.list("a", &names("a", 200));
        let (entered, gate) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        bench
            .refresher
            .sweep_waits_at(Bench::id("ours"), Arc::clone(&entered), Arc::clone(&gate));
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        let held = tokio::time::timeout(Duration::from_secs(10), entered.acquire())
            .await
            .expect("the sweep reached ours");
        drop(held.expect("the semaphore is open"));
        revised(
            &bench.manager,
            &[(
                "node.toml",
                &format!("outbound_proxy = \"socks5://{}\"\n", proxy.address()),
            )],
        );
        // The held sweep, and the one after it, which meets the same wait once more.
        gate.add_permits(2);
        let attempt = tokio::time::timeout(Duration::from_secs(10), bench.recorded("ours"))
            .await
            .expect("ours was read");
        assert_eq!(attempt.state, record::State::Read, "{attempt:?}");
        assert_eq!(
            proxy.sent().connects,
            [format!("list.invalid:{}", origin.port())]
        );
        assert!(fixture.asked().is_empty(), "{:?}", fixture.asked());
        sweeping.abort();
    }

    /// With a proxy in `node.toml` and the kinds of the defaults, a pass reads its list over HTTPS
    /// through the proxy, which is asked for the name and port of the list with the stored
    /// password, and this machine looks up nothing and opens no socket but the one to the proxy.
    /// The routes are those of the revision of the pass, which the switch reads from its snapshot.
    /// Break: build the way of
    /// a pass with `Routes::direct()` (the fixture is asked for `list.invalid`, which it does not
    /// know).
    #[tokio::test]
    async fn a_pass_takes_the_routes_of_its_revision_through_the_proxy() {
        let node = "outbound_proxy = \"socks5://{proxy}\"\noutbound_proxy_user = \"dns\"\n";
        let (bench, origin, proxy, fixture) = proxied_list(node, right()).await;
        let id = Bench::id("ours");
        assert!(matches!(
            bench.refresher.one(&id, None).await,
            Refreshed::Ran(_)
        ));
        assert_eq!(bench.recorded("ours").await.state, record::State::Read);
        assert!(bench.blocks("ours", "a7.example.com"));
        let sent = proxy.sent();
        assert!(sent.accepted >= 1, "the proxy was asked nothing");
        assert_eq!(sent.connects, [format!("list.invalid:{}", origin.port())]);
        assert_eq!(sent.logins, [(b"dns".to_vec(), b"right".to_vec())]);
        assert!(fixture.asked().is_empty(), "{:?}", fixture.asked());
        assert_eq!(fixture.opened(), [proxy.address()]);
    }

    /// A host of the bypass list goes direct, by the lookup of this machine, and the proxy is
    /// asked nothing. It is the control of the counts of the fixture in the test above and the one
    /// below: a direct fetch shows its lookup. Break: drop the bypass list from the routes.
    #[tokio::test]
    async fn a_host_of_the_bypass_list_goes_direct() {
        let node = "outbound_proxy = \"socks5://{proxy}\"\noutbound_proxy_bypass = [\"invalid\"]\n";
        let (bench, _origin, proxy, fixture) = proxied_list(node, right()).await;
        let id = Bench::id("ours");
        let _ = bench.refresher.one(&id, None).await;
        assert_eq!(proxy.sent().accepted, 0);
        assert_eq!(fixture.asked(), ["list.invalid"]);
    }

    /// A password that the kind cannot carry, 300 bytes under SOCKS5 with a user, or one that does
    /// not read, and none under SOCKS5 with a user: each pass fails with the words of the proxy,
    /// keeps nothing new, and goes nowhere: no socket, no lookup, and no connection of the proxy
    /// (task 15, "none goes direct", review PW-P-005). Break: fall back to a direct fetch, or read
    /// an unreadable password as none.
    #[tokio::test]
    async fn a_password_that_cannot_go_fails_each_pass_and_goes_nowhere() {
        let node = "outbound_proxy = \"socks5://{proxy}\"\noutbound_proxy_user = \"dns\"\n";
        for (password, words) in [
            (
                crate::Password::new(Some(outbound::Credential::Password(
                    tadoru_core::Secret::new("a".repeat(300)),
                ))),
                "longer than SOCKS5 carries",
            ),
            (
                crate::Password::new(Some(outbound::Credential::Unreadable)),
                "unreadable",
            ),
            (crate::Password::new(None), "password"),
        ] {
            let (bench, _origin, proxy, fixture) = proxied_list(node, password).await;
            let id = Bench::id("ours");
            let _ = bench.refresher.one(&id, None).await;
            let attempt = bench.recorded("ours").await;
            assert_eq!(attempt.state, record::State::Unreachable, "{words}");
            let why = attempt.unreachable.clone().unwrap_or_default();
            assert!(why.contains(words), "{words}: {why}");
            assert_eq!(proxy.sent().accepted, 0, "{words}");
            assert!(fixture.asked().is_empty(), "{words}: {:?}", fixture.asked());
            assert!(
                fixture.opened().is_empty(),
                "{words}: {:?}",
                fixture.opened()
            );
        }
    }

    /// The upgrade to the rule of every hop: a source on a host of the house that was read
    /// while it was `private` and then is not, as a source read by an older build is after the
    /// upgrade, keeps serving its stored body, from memory and after a start, while each pass is
    /// refused as `inside`. Such a pass waits the interval of the source rather than the half minute
    /// of a host that is down, and the line of the log names no address. Marking it `private` again
    /// makes it due at once. Break: retry it in half a minute, drop the content, leave `private` out
    /// of the deadline, or log the text.
    #[tokio::test]
    async fn a_list_of_the_house_without_private_keeps_its_body_and_waits() {
        use crate::fetch::tests::fakes::Lookups;
        let origin = crate::fetch::tests::Origin::start_named(
            "lists.lan",
            vec![
                crate::fetch::tests::Canned::ok(&names("a", 200)),
                crate::fetch::tests::Canned::ok(&names("a", 200)),
            ],
        )
        .await;
        let fixture = Lookups::new(&[("lists.lan", std::net::IpAddr::from([127, 0, 0, 1]))]);
        let plain = format!(
            "[[source]]\nid = \"ours\"\nurl = \"{}\"\n",
            origin.url_at("lists.lan", "/l")
        );
        let marked = format!("{plain}private = true\n");
        let bench = Bench::new(&marked, Some(origin.strict().with_net(fixture.net())));
        let id = Bench::id("ours");
        assert!(matches!(
            bench.refresher.one(&id, None).await,
            Refreshed::Ran(_)
        ));
        assert_eq!(bench.recorded("ours").await.state, record::State::Read);
        assert!(bench.blocks("ours", "a7.example.com"));

        bench.publish(&plain);
        let (kept, logging) = crate::store::tests::logging();
        assert!(matches!(
            bench.refresher.one(&id, None).await,
            Refreshed::Ran(_)
        ));
        drop(logging);
        let logged = kept.text();
        assert!(logged.contains("was not read"), "{logged}");
        let attempt = bench.reported.load().get(&id).cloned().expect("a record");
        assert_eq!(attempt.state, record::State::Unreachable);
        assert_eq!(attempt.unreached, Some(record::Unreached::Inside));
        assert!(
            attempt
                .unreachable
                .as_deref()
                .is_some_and(|why| why.contains("127.0.0.1")),
            "{attempt:?}"
        );
        assert!(bench.blocks("ours", "a7.example.com"), "the content went");
        assert!(!logged.contains("127.0.0.1"), "{logged}");
        assert_eq!(
            fixture.opened(),
            [origin.address()],
            "the refused pass opened a socket"
        );

        // A start serves the stored body of the source while its refresh is refused.
        let fresh = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        let snapshot = bench.live.snapshot();
        load(
            &bench.manager,
            snapshot.revision,
            &snapshot.blocking,
            &fresh,
        )
        .await;
        assert!(
            fresh.load().sets().any(|set| set.id == id),
            "a start serves nothing for the source"
        );

        // The sweep waits the interval, not the half minute.
        let before = unix_time();
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(at) = bench.next_at("ours") {
                    return at;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("no deadline");
        let retry = i64::try_from(RETRY.as_secs()).unwrap();
        assert!(waited > before + retry * 10, "{waited} from {before}");
        // Marking it again makes it due at once, so the next read is no longer the one set.
        bench.publish(&marked);
        assert_eq!(
            bench.next_at("ours"),
            None,
            "the deadline stands for a change of private"
        );
        sweeping.abort();
    }

    /// A proxy that is down: the source keeps its body on disk and its set, its record names the
    /// proxy and holds no byte of the credential, the sweep makes one attempt and sets the retry
    /// of half a minute, with no socket before it and one when it is due, under a paused clock, and
    /// nothing goes direct. Then a password cleared under a user: the pass
    /// opens no socket, and the source keeps its body again (`08-outbound-proxy.md`, task 8,
    /// reviews SP-P-003 and SP-P-005). Break: fall back to a direct fetch, or drop the proxy from the
    /// refusal.
    #[tokio::test]
    async fn a_proxy_that_is_down_keeps_the_body_and_names_the_proxy() {
        use crate::fetch::tests::fakes::{Act, Lookups, Proxy};
        let origin = crate::fetch::tests::Origin::start_named(
            "list.invalid",
            vec![crate::fetch::tests::Canned::ok(&names("a", 200))],
        )
        .await;
        let map = [("list.invalid", origin.address())];
        let mut proxy = Proxy::socks5(&map, Act::Tunnel, Some(("MARKERUSER", "MARKERPASS"))).await;
        let fixture = Lookups::new(&[]);
        let routes = tadoru_core::Routes::new(
            tadoru_core::Proxy::new(tadoru_core::ProxyKind::Socks5, proxy.address()),
            vec![tadoru_core::RequestKind::Blocklists],
            Vec::new(),
            Some(String::from("MARKERUSER")),
        )
        .unwrap();
        let password = crate::Password::new(Some(outbound::Credential::Password(
            tadoru_core::Secret::new("MARKERPASS"),
        )));
        let text = format!(
            "[[source]]\nid = \"ours\"\nurl = \"{}\"\n",
            origin.url_at("list.invalid", "/l")
        );
        let node = format!(
            "outbound_proxy = \"socks5://{}\"\noutbound_proxy_for = [\"blocklists\"]\n\
             outbound_proxy_user = \"MARKERUSER\"\n",
            proxy.address()
        );
        let bench = Bench::with_node(
            &text,
            Some(origin.strict().with_net(fixture.net())),
            &node,
            password.clone(),
        );
        assert_eq!(bench.live.snapshot().node.routes(), &routes);
        let id = Bench::id("ours");
        assert!(matches!(
            bench.refresher.one(&id, None).await,
            Refreshed::Ran(_)
        ));
        assert_eq!(bench.recorded("ours").await.state, record::State::Read);
        assert!(bench.blocks("ours", "a7.example.com"));
        let state = bench.manager.roots().state.path.clone();
        let body = crate::store::stored_with_body(&state, &id).and_then(|held| held.body);
        assert!(body.is_some(), "no body on disk");

        proxy.stop().await;
        // The proxy is down, and its sockets are refused with no IO, so the paused clock of the
        // sweep outruns nothing (review SP-001).
        fixture.refuse(proxy.address());
        let opened = fixture.opened().len();
        tokio::time::pause();
        let before = unix_time();
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        fixture.sockets(opened + 1, Duration::from_secs(10)).await;
        let failed = async {
            loop {
                if let Some(attempt) = bench.reported.load().get(&id)
                    && attempt.state == record::State::Unreachable
                {
                    return attempt.clone();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let failed = tokio::time::timeout(Duration::from_secs(10), failed)
            .await
            .expect("no pass recorded the proxy that is down");
        let after = unix_time();
        let why = failed.unreachable.clone().unwrap_or_default();
        assert!(
            why.contains(&format!("through the proxy socks5://{}", proxy.address())),
            "{why}"
        );
        for marker in ["MARKERUSER", "MARKERPASS", "TUFSS0VSVVNFUjpNQVJLRVJQQVNT"] {
            assert!(!why.contains(marker), "{why}");
            assert!(!format!("{failed:?}").contains(marker), "{failed:?}");
        }
        let source = bench.live.snapshot().blocking.sources()[0].clone();
        for json in [false, true] {
            let logged = crate::store::tests::logged_as(json, || {
                say(
                    &source,
                    &Outcome::Unreachable(Unreached::Unconnected, why.clone()),
                    &Warned::default(),
                )
            });
            // The kind alone: the proxy and the address are in the record, for an admin.
            assert!(!logged.contains("socks5://"), "{json}: {logged}");
            assert!(
                logged.contains(Unreached::Unconnected.coarse()),
                "{json}: {logged}"
            );
            assert!(!logged.contains("MARKER"), "{json}: {logged}");
        }
        let retry = i64::try_from(RETRY.as_secs()).unwrap();
        let again = bench.next_at("ours").expect("a retry");
        assert!(
            again >= before + retry && again <= after + retry + retry / 10 + 1,
            "{again} for the retry from {before}..{after}"
        );
        // One attempt of the pass, to the proxy alone, and none direct.
        assert_eq!(fixture.opened()[opened..], [proxy.address()]);
        assert!(fixture.asked().is_empty(), "{:?}", fixture.asked());

        // The sweep runs on under the paused clock: no socket before the retry is due, then one
        // when it is, half a minute later and a tenth of jitter at most.
        fixture.sockets(opened + 2, RETRY * 4).await;
        let at = fixture.opened_at();
        let waited = at[opened + 1] - at[opened];
        assert!(
            waited >= RETRY && waited <= RETRY + RETRY / 10 + Duration::from_secs(1),
            "the retry came after {waited:?}"
        );
        assert_eq!(
            fixture.opened()[opened..],
            [proxy.address(), proxy.address()]
        );
        // The sweep can hold the pass a moment after its record, so it ends before the pass below.
        sweeping.abort();
        let _ = sweeping.await;
        tokio::time::resume();
        assert_eq!(origin.requests().len(), 1);
        assert!(
            bench.blocks("ours", "a7.example.com"),
            "the set was dropped"
        );
        assert_eq!(
            crate::store::stored_with_body(&state, &id).and_then(|held| held.body),
            body,
            "the body on disk changed"
        );

        // A user with its password cleared: refused before any socket, and the body stays.
        password.set(None);
        let opened = fixture.opened().len();
        let Refreshed::Ran(attempt) = bench.refresher.one(&id, None).await else {
            panic!("the pass did not run");
        };
        assert_eq!(attempt.state, record::State::Unreachable);
        let why = attempt.unreachable.clone().unwrap_or_default();
        assert!(
            why.contains("the proxy needs a password, and none is set"),
            "{why}"
        );
        assert_eq!(
            fixture.opened().len(),
            opened,
            "a socket for a refused credential"
        );
        assert!(bench.blocks("ours", "a7.example.com"));
        assert_eq!(
            crate::store::stored_with_body(&state, &id).and_then(|held| held.body),
            body
        );
    }

    /// A revision that changes the list file or the place of a source hides its next read at once,
    /// while the sweep is held on an earlier source and has not set a new deadline. A source that
    /// the revision left as it was keeps its time, and the sweep after the hold sets the new ones.
    /// Break: give the time without `stands_for` in `NextReads::next_at`.
    #[tokio::test]
    async fn a_change_of_a_source_hides_its_next_read_at_once() {
        let text: String = ["a", "b", "c", "d"].map(path_source).concat();
        let bench = Bench::new(&text, None);
        for id in ["a", "b", "c", "d"] {
            bench.list(id, &names(id, 200));
        }
        let (entered, gate) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(1)),
        );
        let armed = (Bench::id("a"), Arc::clone(&entered), Arc::clone(&gate));
        bench.refresher.sweep_waits_at.set(armed).unwrap();
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        bench.recorded("d").await;
        assert!(bench.next_at("d").is_some(), "no next read of d");
        let kept = bench.deadline("d");
        for id in ["a", "b", "c"] {
            assert!(bench.next_at(id).is_some(), "no next read of {id}");
        }

        // The next sweep waits at `a`. The revision changes the file of `a` and of `b`, and moves
        // `c` to another file.
        let holding = gate.acquire().await.unwrap();
        let moved = text.replace("blocklists/c.txt", "blocklists/c2.txt");
        let (a, b, c) = (names("x", 200), names("y", 200), names("z", 200));
        let (a, b, c) = (
            String::from_utf8(a).unwrap(),
            String::from_utf8(b).unwrap(),
            String::from_utf8(c).unwrap(),
        );
        revised(
            &bench.manager,
            &[
                ("blocklists/a.txt", &a),
                ("blocklists/b.txt", &b),
                ("blocklists/c2.txt", &c),
                ("blocking.toml", &moved),
            ],
        );
        drop(entered.acquire_many(2).await.expect("the next sweep waits"));
        for id in ["a", "b", "c"] {
            assert_eq!(bench.next_at(id), None, "the old deadline of {id} shows");
        }
        assert!(
            bench.next_at("d").is_some(),
            "an unchanged source lost its time"
        );
        assert_eq!(bench.deadline("d"), kept, "an unchanged source moved");

        drop(holding);
        bench
            .until(|bench| ["a", "b", "c"].iter().all(|id| bench.next_at(id).is_some()))
            .await;
        sweeping.abort();
    }

    /// A refresh of one source and a refresh of every source move no deadline, so `next_at` stays
    /// as the sweep set it. Break: publish a deadline from a pass somebody asked for.
    #[tokio::test]
    async fn a_refresh_somebody_asks_for_leaves_the_next_read() {
        let bench = Bench::new(&path_source("a"), None);
        bench.list("a", &names("a", 200));
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        bench.recorded("a").await;
        assert!(bench.next_at("a").is_some(), "no next read");
        let at = bench.deadline("a");
        let checked = bench.reported.load()[&Bench::id("a")].checked_at;

        // A second later, so the record of each refresh is a new one.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let ran = bench.refresher.one(&Bench::id("a"), None).await;
        assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
        assert_eq!(bench.deadline("a"), at, "a refresh of one source moved it");
        let ran = bench.refresher.all().await;
        assert_eq!(outcomes(&ran), [(String::from("a"), "ran")]);
        assert_eq!(
            bench.deadline("a"),
            at,
            "a refresh of every source moved it"
        );
        assert!(bench.next_at("a").is_some());
        assert!(bench.reported.load()[&Bench::id("a")].checked_at > checked);
        sweeping.abort();
    }

    /// The published map drops a source that the revision no longer names, as the sweep's own map
    /// does. Break: publish nothing after the narrowing at the end of a sweep.
    #[tokio::test]
    async fn a_source_that_left_leaves_the_next_reads() {
        let text = format!("{}{}", path_source("a"), path_source("b"));
        let bench = Bench::new(&text, None);
        bench.list("a", &names("a", 200));
        bench.list("b", &names("b", 200));
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        bench.recorded("b").await;
        let held =
            |bench: &Bench, id: &str| bench.refresher.next_reads().0.contains_key(&Bench::id(id));
        assert!(held(&bench, "b"));
        bench.publish(&path_source("a"));
        bench.until(|bench| !held(bench, "b")).await;
        assert!(held(&bench, "a"));
        sweeping.abort();
    }

    /// A source `ours` that reads `blocklists/ours.txt` and keeps 75 percent of its rules, with a
    /// refresher over a running manager (`11-console-parity/02-allow-and-block-lists.md`, "A smaller
    /// list").
    struct Accepts {
        _dir: tempfile::TempDir,
        roots: Roots,
        live: Arc<Live>,
        manager: Arc<config::ConfigManager>,
        held: Arc<ArcSwap<Sources>>,
        reported: Arc<ArcSwap<record::Records>>,
        passing: Arc<Passing>,
        refresher: Arc<Refresher>,
    }

    /// The `blocking.toml` of [`Accepts`], with `extra` lines at its top.
    fn accepting_file(extra: &str) -> String {
        format!(
            "{extra}min_rules = 1\n[[source]]\nid = \"ours\"\npath = \"blocklists/ours.txt\"\n\
             min_share_percent = 75\n"
        )
    }

    /// `count` names, one a line.
    fn ours(count: usize) -> String {
        (0..count)
            .map(|at| format!("n{at}.example.com\n"))
            .collect()
    }

    fn accepts(first: usize) -> Accepts {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("config");
        std::fs::create_dir_all(root.join("blocklists")).unwrap();
        std::fs::write(root.join("blocklists/ours.txt"), ours(first)).unwrap();
        std::fs::write(root.join("blocking.toml"), accepting_file("")).unwrap();
        let decided = |at: std::path::PathBuf| config::Decided {
            path: at,
            source: config::Source::Flag,
        };
        let roots = Roots {
            config: decided(root),
            state: decided(dir.path().join("state")),
            runtime: decided(dir.path().join("run")),
        };
        let (live, manager) = running(&roots);
        let held = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        let reported = Arc::new(ArcSwap::from_pointee(record::Records::new()));
        let passing = Arc::new(Passing::new());
        let refresher = Arc::new(Refresher::new(
            Arc::clone(&live),
            Arc::clone(&manager),
            None,
            Arc::clone(&held),
            Arc::clone(&reported),
            Arc::clone(&passing),
            Password::default(),
        ));
        Accepts {
            _dir: dir,
            roots,
            live,
            manager,
            held,
            reported,
            passing,
            refresher,
        }
    }

    impl Accepts {
        fn id(&self) -> blocklist::SourceId {
            blocklist::SourceId::new("ours").unwrap()
        }

        /// The rules that serve `ours` under the revision that runs, where a set serves.
        fn serving(&self) -> Option<usize> {
            let snapshot = self.live.snapshot();
            let source = snapshot.blocking.sources().first()?.clone();
            let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
            self.held.load().get(&key).map(|set| set.rules.len())
        }

        /// A revision whose list file is `count` names.
        fn list(&self, count: usize) -> u64 {
            revised(&self.manager, &[("blocklists/ours.txt", &ours(count))]).0
        }

        /// The rules of the set on disk, where one is there.
        fn on_disk(&self) -> Option<usize> {
            store::stored(&self.roots.state.path, &self.id()).map(|artifact| artifact.rules.len())
        }

        fn later() -> tokio::time::Instant {
            tokio::time::Instant::now() + Duration::from_secs(20)
        }
    }

    fn blake(text: &str) -> blocklist::Checksum {
        blocklist::Checksum::new(*blake3::hash(text.as_bytes()).as_bytes())
    }

    async fn bounded<T>(wait: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(30), wait)
            .await
            .expect("waited 30 seconds")
    }

    /// An accept pass before any pass of the timer publishes the list, with no refusal in the
    /// record to look for.
    #[tokio::test]
    async fn an_accept_before_any_pass_of_the_timer_publishes_the_list() {
        let bench = accepts(40);
        let revision = current(&bench.manager);
        let Accepting::Started(pass) = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
            .await
        else {
            panic!("the guard was free");
        };
        let Refreshed::Ran(attempt) = bounded(pass.finished()).await else {
            panic!("the pass ran");
        };
        assert_eq!(attempt.state, record::State::Read, "{attempt:?}");
        assert_eq!(attempt.refused, None, "{attempt:?}");
        assert_eq!(bench.serving(), Some(40));
        assert_eq!(bench.on_disk(), Some(40));
    }

    /// After the timer refused an older body of the list, an accept of the new one publishes it and
    /// clears the refusal of the record.
    #[tokio::test]
    async fn an_accept_after_the_refusal_of_an_older_body_publishes_the_new_one() {
        let bench = accepts(100);
        bounded(bench.refresher.one(&bench.id(), None)).await;
        assert_eq!(bench.serving(), Some(100));
        bench.list(30);
        let Refreshed::Ran(refused) = bounded(bench.refresher.one(&bench.id(), None)).await else {
            panic!("the pass ran");
        };
        assert_eq!(refused.refused, Some(blake(&ours(30))), "{refused:?}");
        let revision = bench.list(40);
        let Accepting::Started(pass) = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
            .await
        else {
            panic!("the guard was free");
        };
        let Refreshed::Ran(attempt) = bounded(pass.finished()).await else {
            panic!("the pass ran");
        };
        assert_eq!(attempt.refused, None, "{attempt:?}");
        assert_eq!(bench.serving(), Some(40));
    }

    /// A revision that moves during the accept pass, with the same list and the same settings of
    /// the source, publishes nothing, writes no record, and leaves the pair on disk as it was.
    /// After a restart, an ordinary pass over a list that keeps 75
    /// percent of the list that was not accepted, and 30 percent of the one on disk, is refused.
    #[tokio::test]
    async fn a_revision_that_moves_during_an_accept_keeps_memory_and_disk_as_they_were() {
        let bench = accepts(100);
        bounded(bench.refresher.one(&bench.id(), None)).await;
        let revision = bench.list(40);
        let (entered, gate) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        bench
            .refresher
            .wait_at(bench.id(), Arc::clone(&entered), Arc::clone(&gate));
        let before = bench.reported.load().get(&bench.id()).cloned();
        let Accepting::Started(pass) = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
            .await
        else {
            panic!("the guard was free");
        };
        bounded(entered.acquire()).await.unwrap().forget();
        revised(
            &bench.manager,
            &[("blocking.toml", &accepting_file("refresh_hours = 12\n"))],
        );
        gate.add_permits(1);
        assert!(matches!(
            bounded(pass.finished()).await,
            Refreshed::Superseded
        ));
        assert_eq!(bench.serving(), Some(100));
        assert_eq!(bench.on_disk(), Some(100), "the pair of the old list stays");
        assert_eq!(bench.reported.load().get(&bench.id()).cloned(), before);

        // A restart: nothing serves, and the pair on disk is the baseline of the next pass.
        let held = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        let restarted = Arc::new(Refresher::new(
            Arc::clone(&bench.live),
            Arc::clone(&bench.manager),
            None,
            Arc::clone(&held),
            Arc::new(ArcSwap::from_pointee(record::Records::new())),
            Arc::new(Passing::new()),
            Password::default(),
        ));
        bench.list(30);
        let Refreshed::Ran(attempt) = bounded(restarted.one(&bench.id(), None)).await else {
            panic!("the pass ran");
        };
        assert_eq!(attempt.state, record::State::Refused, "{attempt:?}");
        assert_eq!(attempt.refused, Some(blake(&ours(30))), "{attempt:?}");
        assert!(held.load().is_empty());
    }

    /// A guard that a pass holds past the deadline starts nothing, and so does a free guard with a
    /// deadline that passed. The control: a free guard with a deadline ahead starts the pass.
    #[tokio::test]
    async fn an_accept_with_no_guard_by_its_deadline_starts_nothing() {
        let bench = accepts(40);
        let revision = current(&bench.manager);
        let holding = bench.passing.try_hold().expect("the guard is free");
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        let answer = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(40)), deadline)
            .await;
        assert!(matches!(answer, Accepting::NotStarted), "{answer:?}");
        assert!(tokio::time::Instant::now() >= deadline);
        // A task that the accept left waiting for the guard runs, and joins the queue, before the
        // guard goes.
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        drop(holding);
        assert!(
            bench.passing.try_hold().is_some(),
            "a wait that gave up holds no guard"
        );
        let past = tokio::time::Instant::now();
        let answer = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(40)), past)
            .await;
        assert!(matches!(answer, Accepting::NotStarted), "{answer:?}");
        assert_eq!(bench.serving(), None);
        assert!(bench.reported.load().get(&bench.id()).is_none());
        let Accepting::Started(pass) = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
            .await
        else {
            panic!("the guard was free");
        };
        assert!(matches!(bounded(pass.finished()).await, Refreshed::Ran(_)));
        assert_eq!(bench.serving(), Some(40));
    }

    /// A guard that comes free before the deadline, to a wait that runs again only after it, starts
    /// nothing and gives the guard back: the wait with a timer takes the free guard, and the clock
    /// read after it refuses.
    #[tokio::test(start_paused = true)]
    async fn a_guard_taken_after_the_deadline_starts_nothing() {
        let bench = accepts(40);
        let revision = current(&bench.manager);
        let holding = bench.passing.try_hold().expect("the guard is free");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let refresher = Arc::clone(&bench.refresher);
        let (id, checksum) = (bench.id(), blake(&ours(40)));
        let waiting = tokio::spawn(async move {
            refresher
                .accept_after(&id, revision, checksum, deadline)
                .await
        });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(!waiting.is_finished(), "the accept waits for the guard");
        drop(holding);
        tokio::time::advance(Duration::from_secs(2)).await;
        let answer = waiting.await.unwrap();
        assert!(matches!(answer, Accepting::NotStarted), "{answer:?}");
        assert!(
            bench.passing.try_hold().is_some(),
            "the guard is free again"
        );
        assert_eq!(bench.serving(), None);
    }

    /// The pass of an accept runs on in its own task with the guard while its caller waits, and
    /// publishes once it is let go. Nothing else passes meanwhile.
    #[tokio::test]
    async fn an_accept_pass_runs_on_with_its_guard_and_publishes() {
        let bench = accepts(40);
        let revision = current(&bench.manager);
        let (entered, gate) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        bench
            .refresher
            .wait_at(bench.id(), Arc::clone(&entered), Arc::clone(&gate));
        let Accepting::Started(pass) = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
            .await
        else {
            panic!("the guard was free");
        };
        bounded(entered.acquire()).await.unwrap().forget();
        assert!(
            bench.passing.try_hold().is_none(),
            "the accept holds the guard"
        );
        assert!(matches!(
            bench.refresher.one(&bench.id(), None).await,
            Refreshed::Busy
        ));
        assert_eq!(bench.serving(), None);
        gate.add_permits(1);
        assert!(matches!(bounded(pass.finished()).await, Refreshed::Ran(_)));
        assert_eq!(bench.serving(), Some(40));
        assert!(
            bench.passing.try_hold().is_some(),
            "the guard is free again"
        );
    }

    /// The disk write of an accept runs off the runtime: with the write held, a timeout on the one
    /// thread of the runtime still fires, and the pass publishes once the write is let go (review
    /// UA2-001). A write on the runtime thread blocks it for the 5 seconds of the hold, and the
    /// timeout then finds the pass finished.
    #[tokio::test]
    async fn a_held_disk_write_of_an_accept_leaves_the_runtime_free() {
        let bench = accepts(40);
        let revision = current(&bench.manager);
        let (started, release) = hooks::hold_commit(&bench.roots.state.path);
        let Accepting::Started(pass) = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
            .await
        else {
            panic!("the guard was free");
        };
        let heard = tokio::task::spawn_blocking(move || {
            started.recv_timeout(Duration::from_secs(10)).is_ok()
        });
        assert!(bounded(heard).await.unwrap(), "the write started");
        let mut pass = Box::pin(pass.finished());
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut pass)
                .await
                .is_err(),
            "the pass waits for its write, and the timeout fires meanwhile"
        );
        assert_eq!(bench.serving(), Some(40), "the set serves before the write");
        assert!(
            bench.passing.try_hold().is_none(),
            "the write holds the guard"
        );
        release.send(()).unwrap();
        assert!(matches!(bounded(pass).await, Refreshed::Ran(_)));
        assert_eq!(bench.on_disk(), Some(40));
        assert!(bench.passing.try_hold().is_some());
    }

    /// A checksum that the file of the pinned revision does not hash to publishes nothing and
    /// writes no record.
    #[tokio::test]
    async fn an_accept_of_another_checksum_is_superseded_with_no_record() {
        let bench = accepts(40);
        let revision = current(&bench.manager);
        let Accepting::Started(pass) = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(41)), Accepts::later())
            .await
        else {
            panic!("the guard was free");
        };
        assert!(matches!(
            bounded(pass.finished()).await,
            Refreshed::Superseded
        ));
        assert_eq!(bench.serving(), None);
        assert!(bench.reported.load().get(&bench.id()).is_none());
        assert_eq!(bench.on_disk(), None);
    }

    /// An accept pinned to a revision that no longer runs starts and publishes nothing.
    #[tokio::test]
    async fn an_accept_of_an_older_revision_is_superseded() {
        let bench = accepts(40);
        let revision = current(&bench.manager);
        bench.list(41);
        let Accepting::Started(pass) = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
            .await
        else {
            panic!("the guard was free");
        };
        assert!(matches!(
            bounded(pass.finished()).await,
            Refreshed::Superseded
        ));
        assert_eq!(bench.serving(), None);
    }

    /// An accept pass that panics answers `Failed`, and the guard is free again.
    #[tokio::test]
    async fn an_accept_pass_that_panics_gives_the_guard_back() {
        let bench = accepts(40);
        let revision = current(&bench.manager);
        bench.refresher.panic_at(bench.id());
        let Accepting::Started(pass) = bench
            .refresher
            .accept_after(&bench.id(), revision, blake(&ours(40)), Accepts::later())
            .await
        else {
            panic!("the guard was free");
        };
        assert!(matches!(bounded(pass.finished()).await, Refreshed::Failed));
        bounded(async {
            while bench.passing.try_hold().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }

    /// The words of the warning of a list file that does not read.
    const NO_FILE: &str = "the list file of a blocklist source did not read";

    /// A sweep over source `id` of `bench`, until its record, and the published time of its next
    /// read with the interval of that record, checked against the clock around the pass. The
    /// interval is longer than the half minute of a host that did not answer. The sweep runs on,
    /// waiting for its next deadline or a revision, and holds no guard of the passes meanwhile.
    ///
    /// Held by signals, not by time: the sweep waits at
    /// a gate in its pass over `id`, which holds the guard of the passes, and the test then waits
    /// for that guard, which the sweep gives back once the pass has logged its line. Each wait ends
    /// at ten seconds. Later passes of the sweep go through the gate, which stays open.
    async fn swept_to_its_interval(
        bench: &Bench,
        id: &str,
    ) -> (record::Attempt, tokio::task::JoinHandle<()>) {
        let (entered, gate) = (
            Arc::new(tokio::sync::Semaphore::new(0)),
            Arc::new(tokio::sync::Semaphore::new(0)),
        );
        bench
            .refresher
            .sweep_waits_at(Bench::id(id), Arc::clone(&entered), Arc::clone(&gate));
        let before = unix_time();
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        let within = Duration::from_secs(10);
        drop(
            tokio::time::timeout(within, entered.acquire())
                .await
                .expect("the sweep came to the gate"),
        );
        gate.add_permits(1);
        drop(
            tokio::time::timeout(within, bench.passing.hold())
                .await
                .expect("the pass of the sweep ended")
                .expect("the guard of the passes"),
        );
        let after = unix_time();
        // The deadline is published before the record is written, and both before the guard goes.
        let unread = bench
            .reported
            .load()
            .get(&Bench::id(id))
            .cloned()
            .expect("the pass recorded the source");
        assert_eq!(unread.state, record::State::Unreachable, "{unread:?}");
        let every = i64::from(unread.interval_minutes.expect("an interval")) * 60;
        let retry = i64::try_from(RETRY.as_secs()).unwrap();
        assert!(every > retry, "{every}");
        let at = bench.next_at(id).expect("a next read");
        assert!(
            at >= before + every && at <= after + every + every / 10 + 1,
            "{at} for {every} s from {before}..{after}"
        );
        (unread, sweeping)
    }

    /// Two passes over source `id` that somebody asked for, each recorded.
    async fn asked_twice(bench: &Bench, id: &str) {
        for _ in 0..2 {
            let ran = tokio::time::timeout(
                Duration::from_secs(10),
                bench.refresher.one(&Bench::id(id), None),
            )
            .await
            .expect("the pass ended");
            assert!(matches!(ran, Refreshed::Ran(_)), "{ran:?}");
        }
    }

    /// A list file that the revision does not hold is read again at the interval of the source, not
    /// after the half minute, and the log says so once over three passes. A
    /// revision that brings the file is read at once. Breaks: give `NoFile` the half minute, or warn
    /// at each pass.
    #[tokio::test]
    async fn a_list_file_the_revision_lacks_waits_its_interval_and_warns_once() {
        let bench = Bench::new(&path_source("lacking"), None);
        let (kept, _logging) = crate::store::tests::logging();
        let (unread, sweeping) = swept_to_its_interval(&bench, "lacking").await;
        assert!(
            unread
                .unreachable
                .as_deref()
                .is_some_and(|error| error.contains("holds no file at blocklists/lacking.txt")),
            "{unread:?}"
        );
        asked_twice(&bench, "lacking").await;
        let text = kept.text();
        assert_eq!(text.matches(NO_FILE).count(), 1, "{text}");
        // A revision that brings the file wakes the sweep that waits for the interval, and the
        // source is due at once.
        bench.list("lacking", &names("lacking", 200));
        bench
            .until(|bench| {
                bench
                    .reported
                    .load()
                    .get(&Bench::id("lacking"))
                    .map(|a| a.state)
                    == Some(record::State::Read)
            })
            .await;
        sweeping.abort();
    }

    /// A list file of the running generation that does not read as its record says waits the
    /// interval of the source too, and warns once. Break: keep the half minute for
    /// a file that did not read.
    #[tokio::test]
    async fn a_damaged_list_file_waits_its_interval_and_warns_once() {
        let bench = Bench::new(&path_source("damaged"), None);
        bench.list("damaged", &names("damaged", 200));
        let running = bench.live.revision();
        let file = bench
            .manager
            .generations()
            .directory(running)
            .join("blocklists/damaged.txt");
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, b"not the recorded bytes\n").unwrap();
        let (kept, _logging) = crate::store::tests::logging();
        let (unread, sweeping) = swept_to_its_interval(&bench, "damaged").await;
        assert!(
            unread
                .unreachable
                .as_deref()
                .is_some_and(|error| error.contains("does not read")),
            "{unread:?}"
        );
        asked_twice(&bench, "damaged").await;
        sweeping.abort();
        let text = kept.text();
        assert_eq!(text.matches(NO_FILE).count(), 1, "{text}");
    }

    /// The warning comes again only where its words change, or where the source did something else
    /// in between. Break: forget nothing on another outcome.
    #[tokio::test]
    async fn the_warning_of_a_list_file_comes_again_only_after_a_change() {
        let bench = Bench::new(&path_source("words"), None);
        let snapshot = bench.live.snapshot();
        let source = snapshot.blocking.sources().first().unwrap().clone();
        let warned = Warned::default();
        let lacking = Outcome::NoFile(String::from(
            "revision 1 holds no file at blocklists/words.txt",
        ));
        let other = Outcome::NoFile(String::from(
            "revision 2 holds no file at blocklists/words.txt",
        ));
        let unchanged = Outcome::Unchanged {
            body: None,
            expires: None,
            fetched: None,
        };
        let warnings = |outcomes: &[&Outcome]| {
            crate::store::tests::logged_as(false, || {
                for outcome in outcomes {
                    say(&source, outcome, &warned);
                }
            })
            .matches(NO_FILE)
            .count()
        };
        assert_eq!(warnings(&[&lacking, &lacking]), 1, "once for two passes");
        assert_eq!(warnings(&[&lacking]), 0, "said already");
        assert_eq!(warnings(&[&other]), 1, "other words");
        assert_eq!(
            warnings(&[&unchanged, &other]),
            1,
            "again after something else"
        );
    }

    /// A file of the generation that the system refuses to open, as for too many open files, is no
    /// fact of the generation: the record is `unreachable`, and the next read is in half a minute.
    /// Break: map every error of the read to `NoFile`.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_list_file_that_the_system_does_not_open_is_tried_again_in_half_a_minute() {
        use std::os::unix::fs::PermissionsExt as _;
        let bench = Bench::new(&path_source("closed"), None);
        bench.list("closed", &names("closed", 200));
        let file = bench
            .manager
            .generations()
            .directory(bench.live.revision())
            .join("blocklists/closed.txt");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&file).is_ok() {
            // A root that opens any file cannot see this case.
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
            return;
        }
        let before = unix_time();
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        let unread = bench.recorded("closed").await;
        let after = unix_time();
        bench.until(|bench| bench.next_at("closed").is_some()).await;
        sweeping.abort();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(unread.state, record::State::Unreachable, "{unread:?}");
        let retry = i64::try_from(RETRY.as_secs()).unwrap();
        let again = bench.next_at("closed").expect("a retry");
        assert!(
            again >= before + retry && again <= after + retry + retry / 10 + 1,
            "{again} for the retry from {before}..{after}"
        );
    }

    /// Which errors of a read of a list file are facts of the generation.
    #[test]
    fn only_a_fact_of_the_generation_is_lasting() {
        let file = std::path::Path::new("blocklists/x.txt");
        let invalid = |problem: &str| {
            config::CommandError::Invalid(config::ConfigError::invalid(
                file,
                "configuration",
                problem,
            ))
        };
        assert!(lasting(&invalid("does not match what was recorded for it")));
        assert!(lasting(&invalid("is larger than 16777216 bytes")));
        assert!(!lasting(&invalid(
            "changed while it was read: it was moved, removed or replaced"
        )));
        let system = std::io::Error::from_raw_os_error(24);
        assert!(!lasting(&config::CommandError::Invalid(
            config::ConfigError::unreadable(file, &system)
        )));
    }

    /// A damaged list file that a rollback mends with the same bytes is read at once, not at the
    /// interval: the deadline after the damage stands for the damaged revision alone (review
    /// RW-A-002). Break: drop the revision from the check of a deadline.
    #[tokio::test]
    async fn a_rollback_that_mends_a_damaged_file_is_read_at_once() {
        let bench = Bench::new(&path_source("mended"), None);
        bench.list("mended", &names("mended", 200));
        let healthy = bench.live.revision();
        bench.publish(&format!("# another revision\n{}", path_source("mended")));
        let damaged = bench.live.revision();
        assert_ne!(healthy, damaged);
        let file = bench
            .manager
            .generations()
            .directory(damaged)
            .join("blocklists/mended.txt");
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, b"not the recorded bytes\n").unwrap();
        let (unread, sweeping) = swept_to_its_interval(&bench, "mended").await;
        assert_eq!(unread.state, record::State::Unreachable, "{unread:?}");
        submitted(&bench.manager, config::Payload::Rollback { to: healthy });
        bench
            .until(|bench| {
                bench
                    .reported
                    .load()
                    .get(&Bench::id("mended"))
                    .map(|a| a.state)
                    == Some(record::State::Read)
            })
            .await;
        sweeping.abort();
    }

    /// A source that leaves the configuration leaves no words of a warning, also where no other
    /// source is due in that sweep.
    #[tokio::test]
    async fn a_source_that_leaves_is_forgotten_by_the_warnings() {
        let text = format!("{}{}", path_source("leaving"), path_source("staying"));
        let bench = Bench::new(&text, None);
        bench.list("staying", &names("staying", 200));
        let sweeping = tokio::spawn(keep_current(
            Arc::clone(&bench.refresher),
            std::collections::BTreeMap::new(),
        ));
        bench.recorded("leaving").await;
        bench.recorded("staying").await;
        let warned = |bench: &Bench| {
            bench
                .refresher
                .warned
                .0
                .lock()
                .unwrap()
                .contains_key(&Bench::id("leaving"))
        };
        bench.until(warned).await;
        bench.publish(&path_source("staying"));
        bench.until(|bench| !warned(bench)).await;
        sweeping.abort();
    }
}
