//! The task that keeps the sources current.
//!
//! One pass per interval, one source at a time. A pass fetches a body, reads it with the
//! `blocklist` reader, and says what it found.
//!
//! What it does: it fetches a source, reads it, gates it on six numbers, compiles it, makes the
//! compiled set current and writes the pair to disk, so a name in a list is blocked from the pass
//! that read it and from the first query after a restart. Each source has its own due time, from
//! its own setting or from the expiry its publisher declares.
//!
//! Sequential rather than parallel. Three lists are three fetches of a few megabytes and one
//! sort each, and doing them together on a machine with one core is how a refresh becomes
//! something an operator notices.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use blocklist::record::Unreached;
use blocklist::{Compiled, Compiler, Counts, Rules, Sources, artifact, gate, record};
use config::blocking::{Blocking, Origin, Source};
use config::{Live, Roots};
use sha2::Digest as _;
use tadoru_core::{Revision, UnixSeconds};

use crate::arrived::ArrivedAt;
use crate::fetch::{Asking, Fetched, Fetcher, Password, Problem, Way};
use crate::store;

/// How long to wait before trying a source that did not arrive.
///
/// A boot often runs before the network is up, so a source that did not arrive is tried again after
/// this wait.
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
/// body that the set was compiled from. Each of these leaves the source to the first pass.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotTheFile {
    /// The revision holds no file at the path of the source.
    #[error("revision {revision} holds no file at {path}")]
    Absent { revision: Revision, path: PathBuf },
    /// The revision has a file there, and it does not read as the revision recorded it.
    #[error("the file {path} of revision {revision} does not read: {why}")]
    Unreadable {
        revision: Revision,
        path: PathBuf,
        why: String,
    },
    /// The file of the revision is another body than the one the stored set was compiled from.
    #[error("the stored set was compiled from another file than {path} of revision {revision}")]
    Other { revision: Revision, path: PathBuf },
    /// Another revision went in force before the fetch of a pass of `revision` started, so the
    /// pass fetches nothing, and the revision that runs reads the source again.
    #[error(
        "revision {revision} no longer runs, so the source is read again under the one that runs"
    )]
    Overtaken { revision: Revision },
}

/// The blake3 of the list file at `path` of `revision`, read with
/// [`config::ConfigManager::file_of`], which holds it to the manifest. A read of up to the bound of
/// a list file, so a caller on a runtime runs it on a blocking thread.
fn revision_file(
    manager: &config::ConfigManager,
    revision: Revision,
    path: &Path,
) -> Result<blocklist::Checksum, NotTheFile> {
    match manager.file_of(revision.value(), path) {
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
    revision: Revision,
    path: &Path,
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
/// cannot disagree. Where the stored body is in memory, the SHA-256 of the body against the digest
/// of the file in the recorded manifest of the revision decides, with no read of the file. That
/// manifest is what `verified_current` checked the generation against before a start loads. Where
/// the body is not in memory, or the record does not read, the file is read with
/// [`config::ConfigManager::file_of`] and its blake3 is compared with the `record.body` of the
/// artifact. Each path is read once, so sources that share a file cost one read, and each source
/// compares its own body.
///
/// It reads files of up to the bound of a list file, so a caller on a runtime runs it on a blocking
/// thread.
pub struct RevisionFiles {
    manager: Arc<config::ConfigManager>,
    revision: Revision,
    /// The digests of the recorded manifest, read at the first need: `None` until then, and
    /// `Some(None)` where the record did not read.
    recorded: Option<Option<config::generation::Digests>>,
    /// The blake3 of each file of the revision that was read, or why it did not read, by path.
    files: std::collections::BTreeMap<PathBuf, Result<blocklist::Checksum, NotTheFile>>,
}

impl RevisionFiles {
    /// The files of `revision`, with nothing read yet.
    pub fn new(manager: Arc<config::ConfigManager>, revision: Revision) -> Self {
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
            self.recorded = Some(self.manager.recorded_digests(self.revision.value()).ok());
        }
        self.recorded.as_ref().and_then(Option::as_ref)
    }

    /// The blake3 of the file at `path` of the revision, read once.
    fn file(&mut self, path: &Path) -> Result<blocklist::Checksum, NotTheFile> {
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
        // digest describes.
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
    /// compared with the recorded manifest, so a damaged file of the generation hides no edit.
    /// Where the record does not read, it is compared with the file of the generation, and a file
    /// there that does not read is no edit: that is damage, which [`RevisionFiles::matches`]
    /// reports. Reads of up to the bound of a file at `path`.
    pub fn edit_waits(&mut self, path: &Path) -> bool {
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
fn checkout_file(root: &Path, path: &Path) -> InCheckout {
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
    revision: Revision,
    blocking: &config::blocking::Blocking,
    held: &Arc<ArcSwap<Sources>>,
) -> ArrivedAt {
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
        let arrived = UnixSeconds::new(found.artifact.record.fetched);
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

    /// The pass of an upload that names `accept`: one pass over `id` that takes the body
    /// `checksum`, pinned to `revision`, the revision of the upload.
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
        revision: Revision,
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
            let done = refresher.pass_pinned(&id, revision.value(), checksum).await;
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
            PassRevision {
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
        // The prepared pair of a pinned pass, named where its set was published and removed where
        // it was not, off the runtime and after the lock, while this pass still holds the guard of
        // the passes, so no other pass writes the pair meanwhile. A crash between the publish and
        // the rename leaves the pair before the accept on disk: the next start serves nothing for
        // the source, and its first pass refuses the list against that pair, so the accept is asked
        // again.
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
/// The sweep keeps one for each source it read, and publishes them all as [`NextReads`], so a route
/// can say when the next read is.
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
    pub fn next_at(&self, source: &Source, blocking: &Blocking) -> Option<UnixSeconds> {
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
        let at = unix_time().saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX));
        Some(UnixSeconds::new(at))
    }
}

pub async fn keep_current(refresher: Arc<Refresher>, loaded: ArrivedAt) {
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
        // the revision had added. Found by review. A test of the running binary holds the sweep
        // here while a file it names exists, so a set that a revision no longer names stays in
        // memory for as long as the test looks at the query path (`tadoru/tests/list_delete.rs`).
        // The sweep says that it waits by a second file beside it, `<file>.held`, so the test knows
        // that no run of the sweep is in progress. A build with debug assertions alone reads the
        // variable.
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
                attempt.content_at = loaded.get(id).map(|at| at.value());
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
                PassRevision {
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
            // that source was a day away.
            //
            // A pass that started before a change publishes nothing, and it writes no record
            // either: a record saying a source was read is a record about the settings that read it.
            // Found by review of a check the publish had and the record did not.
            //
            // One source at a time becomes current, in one swap: until it happens, a request
            // answers from the set that was there. Copying the map is what lets a request read it
            // without a lock.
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
        // unlink. Found by review.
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
pub(crate) struct PassRevision<'a> {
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
    revision: PassRevision<'_>,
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
            // own revision, and the caller reads the source again later. One that goes in force
            // after this look is not seen by this fetch. A pass with no `Live`, as with the server
            // stopped, has one revision only.
            if revision
                .manager
                .live()
                .is_some_and(|live| live.revision() != revision.number)
            {
                return Err(Unread {
                    why: NotTheFile::Overtaken {
                        revision: Revision::new(revision.number),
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
                        revision: Revision::new(number),
                        path,
                    };
                    return Ok((Outcome::NoFile(absent.to_string()), None));
                }
                Ok(Err(error)) => {
                    return Err(Unread {
                        lasting: lasting(&error),
                        why: NotTheFile::Unreadable {
                            revision: Revision::new(number),
                            path,
                            why: error.to_string(),
                        },
                    });
                }
                Err(error) => {
                    return Err(Unread {
                        lasting: false,
                        why: NotTheFile::Unreadable {
                            revision: Revision::new(number),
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
    // The cheap gate is inside, between the read and the sort. That order keeps an HTML error page
    // away from the sort. Running it after `finish` paid for the compile of every body that was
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
    UnixSeconds::of(std::time::SystemTime::now()).value()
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
/// step of the path is resolved twice, so there is no moment between a check and an open for a link
/// to arrive in. The version before this one looked at each step with `lstat` and then opened the
/// whole path, which a directory swapped in the meantime got past: the `lstat` and the open both
/// resolved through the new link, so they agreed with each other. Review found that, and `openat`
/// is the fix.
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
fn read_source(root: &Path, inside: &Path, limit: u64) -> Result<Vec<u8>, Problem> {
    let file = open_inside(root, inside)?;
    read_open(file, root.join(inside).as_path(), limit)
}

/// The file this path names, opened without following a link at any step.
#[cfg(unix)]
fn open_inside(root: &Path, inside: &Path) -> Result<std::fs::File, Problem> {
    use rustix::fs::{Mode, OFlags};

    let refused = |what: &Path, why: &str| {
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
fn open_inside(root: &Path, inside: &Path) -> Result<std::fs::File, Problem> {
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
fn read_open(file: std::fs::File, path: &Path, limit: u64) -> Result<Vec<u8>, Problem> {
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
    _path: &Path,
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

/// A task of this crate that ended without its result, by its id and how it ended, and never by the
/// message of a panic, which the panic hook writes to standard error.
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
mod tests;
