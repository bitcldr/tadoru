//! The task that keeps the sources current.
//!
//! One pass per interval, one source at a time. A pass fetches a body, reads it with the
//! `blocklist` reader, and says what it found. The gates, the artifact on disk, the compiled
//! sets the query path reads and the records an operator asks about are
//! `02-atomic-list-compilation.md`, and this is the shape they grow into.
//!
//! What it does today: it fetches a source, reads it, gates it on its counts, and makes the
//! compiled set current, so a name in a list is blocked from the pass that read it. An
//! operator who names a list sees whether this machine can fetch it, how many rules it holds,
//! and how that compares with the count the publisher declares. What it does not do yet: the
//! artifact on disk, so a restart refetches every source, and the gates that need a history.
//!
//! Sequential rather than parallel. Three lists are three fetches of a few megabytes and one
//! sort each, and doing them together on a machine with one core is how a refresh becomes
//! something an operator notices.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use blocklist::{Compiled, Compiler, Counts, Rules, Sources, artifact};
use config::blocking::{Origin, Source};
use config::{Live, Roots};

use crate::fetch::{Asking, Fetched, Fetcher, Problem};
use crate::store;

/// How long to wait before trying a source that did not arrive.
///
/// A boot often runs before the network is up. `02-atomic-list-compilation.md` makes this a
/// backoff per source, and one short wait for the whole pass is what this slice has.
pub const RETRY: Duration = Duration::from_secs(30);

/// How long between passes, until `refresh_hours` arrives with
/// `02-atomic-list-compilation.md`.
///
/// Both publishers declare an expiry of hours, and the lists change daily. A day is the
/// number that costs a publisher the least while keeping a list fresh enough to be worth
/// having.
pub const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// The most of the interval that jitter adds, as a fraction.
///
/// Every Ariadne fetching one list at midnight is a bill somebody else pays
/// (`01-blocklist-engine.md`).
const JITTER: u32 = 10;

/// The most decoded bytes one source may hold.
///
/// The biggest list on offer is Hagezi's threat feed at about 46 megabytes of text, so this is
/// room for it and a bound on what a source can ask this machine to hold
/// (`02-atomic-list-compilation.md`).
pub const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

/// How long one fetch may take.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// The fewest rules a published source may compile to.
///
/// An empty body, or a maintenance page, compiles into a set that blocks nothing and says
/// nothing. A published list of fewer than a hundred names is one this gate would rather
/// refuse than serve, and `02-atomic-list-compilation.md` makes the number a setting per
/// source for the publisher who really does list forty names.
pub const MIN_RULES: u32 = 100;

/// The fewest rules a file source may compile to.
///
/// A file in the config root is a list the operator wrote, and three names they typed are
/// three names they meant. The gate above is about a publisher whose body arrived empty, which
/// is not a thing a local file does. What a local file does do is get truncated, so zero rules
/// is still refused. Found by running the server against a file of one name.
pub const MIN_RULES_FROM_A_FILE: u32 = 1;

/// The most of a body's candidate lines that may be invalid, as a percentage.
///
/// An HTML error page from a proxy reads as thousands of invalid lines. A candidate line is
/// one that is neither blank nor a comment.
pub const MAX_INVALID_PERCENT: u32 = 20;

/// What one pass did with one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The body was read and compiled, and this is what it held.
    Read(Counts),
    /// The origin says the body this server has is current. Nothing was read.
    Unchanged,
    /// The body arrived and is not a list this server will use.
    Refused(String),
    /// The source could not be reached at all.
    Unreachable(String),
}

/// Publish what is already on disk, so a start blocks before it fetches anything.
///
/// Only a pair whose fingerprint is the one this revision names. A set compiled under other
/// settings is not the set this revision asked for, so it waits for the pass to compile the body
/// again (`02-atomic-list-compilation.md`).
///
/// A source with nothing usable is left to the pass that follows. Nothing here is an error: a
/// first start has nothing on disk, and that is the ordinary case rather than a fault.
pub async fn load(roots: &Roots, sources: &[Source], held: &Arc<ArcSwap<Sources>>) {
    for source in sources {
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
                    reason = %error,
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
        let compiled = found.artifact.compiled(source.exceptions());
        held.store(Arc::new(held.load().with(Arc::new(compiled))));
        tracing::info!(
            source = source.id().as_str(),
            rules = counts.rules,
            "a blocklist source was served from disk"
        );
    }
}

/// Where the bytes of this pass came from.
///
/// Three doors and not two. A stored body is the case a 304 answer opens after a change to the
/// reader: the body on disk is current, and the compiled set beside it was made under settings
/// this build is no longer running (`02-atomic-list-compilation.md`).
enum Arrived {
    /// A body that arrived over the network, with what the origin said about it.
    Body {
        bytes: Vec<u8>,
        etag: Option<String>,
        modified: Option<String>,
        /// The URL that answered, which is the last hop rather than the one asked for.
        from: String,
    },
    /// A body read out of the config root, with the size and time that stand in for a validator.
    File {
        bytes: Vec<u8>,
        local: artifact::Local,
    },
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
pub async fn keep_current(
    live: Arc<Live>,
    roots: Roots,
    fetcher: Option<Fetcher>,
    held: Arc<ArcSwap<Sources>>,
) {
    // What is on disk was loaded before the listeners were bound, by the caller. Doing it here
    // would be a window: this task starts after the listeners, so the first queries of every
    // restart would meet no blocklists (`02-atomic-list-compilation.md`). Found by review.

    // A change to the configuration wakes this, so a source somebody just named is fetched now
    // rather than at the next interval. Without it, naming a list and watching nothing happen
    // for a day is the first thing an operator meets.
    let mut changed = live.changed();
    let mut ran_for = live.revision();
    loop {
        // The revision this pass is for, read before the pass rather than after it. Reading it
        // afterwards marked a revision that landed while the pass ran as one this had already
        // done, and its change then waited a day. Found by review.
        let running = live.revision();
        let sources: Vec<Source> = live.snapshot().blocking.sources().to_vec();
        if sources.is_empty() {
            tracing::debug!("no blocklist source is configured, so there is nothing to fetch");
        }
        let mut waiting = INTERVAL;
        for source in &sources {
            let (outcome, mut compiled) = pass(fetcher.as_ref(), source, &roots).await;
            // A source that did not arrive is tried again soon rather than tomorrow. The first
            // pass of a boot often runs before the network is up, and waiting a day for that is
            // a server that blocks nothing all day (`02-atomic-list-compilation.md`).
            if matches!(outcome, Outcome::Unreachable(_) | Outcome::Refused(_)) {
                waiting = waiting.min(RETRY);
            }
            // One source at a time becomes current, which is the swap this feature is named
            // for: until it happens, a request answers from the set that was there. Copying the
            // map is what lets a request read it without a lock.
            //
            // Nothing is published for a source the configuration no longer names, or under a
            // key no revision asks for. A pass that started before a change would otherwise
            // publish a set that revision never wanted, and re-adding the source later would
            // hand out that stale content. Found by review.
            // A pass that read a body, and a pass whose origin said the body here is current.
            // The second one publishes what is already on disk, which matters where the map has
            // no entry for this source yet. Found by review.
            if matches!(&outcome, Outcome::Read(_) | Outcome::Unchanged)
                && let Some(compiled) = compiled.take()
            {
                let key = blocklist::SourceKey::of(&compiled);
                let snapshot = live.snapshot();
                // The key, and the body's home as well. The home is deliberately not in the
                // fingerprint, so a pass that fetched the old address of a source would
                // otherwise publish that body under a key the new revision also names. Found by
                // review.
                let still_wanted = snapshot.blocking.sources().iter().any(|named| {
                    blocklist::SourceKey::new(named.id().clone(), named.inputs()) == key
                        && named.origin() == source.origin()
                });
                match still_wanted {
                    true => held.store(Arc::new(held.load().with(Arc::new(compiled)))),
                    false => tracing::debug!(
                        source = compiled.id.as_str(),
                        "a source finished after the configuration moved on, so nothing was \
                         published for it"
                    ),
                }
            }
            say(source, &outcome);
        }
        // Now that the pass is done, a set nobody asks for any more stops answering: a source
        // the configuration dropped, and a set compiled under settings a revision moved away
        // from (`02-atomic-list-compilation.md`).
        //
        // At the end rather than at the start. Narrowing first took the old set away before the
        // new one existed, so a request under the revision that named the old one found nothing
        // and forwarded a name it was told to block. Found by review.
        let snapshot = live.snapshot();
        held.store(Arc::new(
            held.load().only(&keys(snapshot.blocking.sources())),
        ));
        drop(snapshot);

        ran_for = running.max(ran_for);

        // Whichever comes first: the interval, or a revision this has not read yet. The
        // channel can skip values, so the revision number is what decides rather than the
        // wake-up itself (`07-hot-reload.md`).
        loop {
            let waited = tokio::select! {
                _ = tokio::time::sleep(next(waiting)) => break,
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

/// The keys a list of sources answers to.
fn keys(sources: &[Source]) -> Vec<blocklist::SourceKey> {
    sources
        .iter()
        .map(|source| blocklist::SourceKey::new(source.id().clone(), source.inputs()))
        .collect()
}

/// One source: get its body, read it, and say what it held.
///
/// The fetcher is optional because a machine whose certificate store gave nothing usable can
/// still read a file in its own config root. Gating both on TLS made a local list depend on
/// something it never touches. Found by review.
pub async fn pass(
    fetcher: Option<&Fetcher>,
    source: &Source,
    roots: &Roots,
) -> (Outcome, Option<Compiled>) {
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
                reason = %error,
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
    let stored = match (source.origin(), &held) {
        (Origin::Url(_), Some(held)) if !compiled_now && same_place => held.body.clone(),
        _ => None,
    };
    if let Some(body) = stored {
        return read_and_publish(
            source,
            roots,
            Arrived::Stored {
                bytes: body,
                record: held.map(|held| held.artifact.record).unwrap_or_default(),
            },
            named,
        )
        .await;
    }

    let validators = held
        .as_ref()
        .filter(|_| compiled_now && same_place)
        .map(|held| &held.artifact.record);

    let fetched = match source.origin() {
        Origin::Url(url) => {
            let Some(fetcher) = fetcher else {
                return (
                    Outcome::Unreachable(String::from(
                        "this machine has no certificate store this build can use, so nothing \
                         is fetched over https",
                    )),
                    None,
                );
            };
            let asking = Asking {
                url: url.clone(),
                etag: validators.and_then(|record| record.etag.clone()),
                modified: validators.and_then(|record| record.modified.clone()),
                limit: MAX_SOURCE_BYTES,
                timeout: FETCH_TIMEOUT,
            };
            match fetcher.fetch(&asking).await {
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
                    let compiled = held.map(|held| held.artifact.compiled(source.exceptions()));
                    return (Outcome::Unchanged, compiled);
                }
                Err(Problem::TooLarge { bytes, limit }) => {
                    return (
                        Outcome::Refused(format!(
                            "the body is more than {limit} bytes decoded, and this read {bytes}"
                        )),
                        None,
                    );
                }
                Err(Problem::Unreachable(said)) => return (Outcome::Unreachable(said), None),
            }
        }
        Origin::Path(path) => {
            // On a blocking thread. Reading 46 megabytes from a disk on the runtime's own
            // thread stalls every query that thread was going to answer. Found by review.
            let root = roots.config.path.clone();
            let inside = path.clone();
            match tokio::task::spawn_blocking(move || read_source(&root, &inside, MAX_SOURCE_BYTES))
                .await
            {
                Ok(Ok((bytes, local))) => Arrived::File { bytes, local },
                // The same answers a fetch gives, so a file past the limit is refused rather
                // than reported as a file that could not be reached. Found by review.
                Ok(Err(Problem::TooLarge { bytes, limit })) => {
                    return (
                        Outcome::Refused(format!(
                            "the file is more than {limit} bytes, and this read {bytes}"
                        )),
                        None,
                    );
                }
                Ok(Err(Problem::Unreachable(said))) => return (Outcome::Unreachable(said), None),
                Err(error) => {
                    return (
                        Outcome::Unreachable(format!("reading the file failed: {error}")),
                        None,
                    );
                }
            }
        }
    };

    read_and_publish(source, roots, fetched, named).await
}

/// Read a body, gate it, compile it, and write the pair.
///
/// The second half of a pass, and its own function because two doors reach it: a body that
/// arrived, and a body already on disk that this build has to compile again.
async fn read_and_publish(
    source: &Source,
    roots: &Roots,
    arrived: Arrived,
    named: String,
) -> (Outcome, Option<Compiled>) {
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
        Arrived::File { bytes, local } => {
            let record = artifact::Record {
                url: named.clone(),
                local: Some(local),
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
    let reading = source.reading();
    let origin = source.origin().clone();
    // One copy of the bytes, read on one thread and written on another. A blocklist body is
    // megabytes, so cloning it to hand to the writer is a copy nobody needs.
    let body = Arc::new(body);
    let reading_body = Arc::clone(&body);
    let read = tokio::task::spawn_blocking(move || {
        let mut compiler = Compiler::new(reading);
        compiler.read_body(&reading_body)?;
        if let Err(why) = a_list(&compiler.counts()) {
            return Ok(Err(why));
        }
        let (rules, counts) = compiler.finish();
        Ok::<_, blocklist::BlocklistError>(Ok((rules, counts)))
    })
    .await;

    let (rules, counts) = match read {
        Ok(Ok(Ok(read))) => read,
        Ok(Ok(Err(why))) => return (Outcome::Refused(why), None),
        Ok(Err(error)) => return (Outcome::Refused(error.to_string()), None),
        // A panic in the reader is a defect in this build, not a source that could not be
        // reached. Saying so is what makes it findable. Found by review.
        Err(error) => {
            return (
                Outcome::Refused(format!("this build could not read the body: {error}")),
                None,
            );
        }
    };

    if let Err(why) = enough(&counts, &rules, &origin) {
        return (Outcome::Refused(why), None);
    }
    let compiled = Compiled {
        id: source.id().clone(),
        rules,
        scope: source.exceptions(),
        counts,
        // The settings this set was compiled under, so a request can tell whether it is the
        // set its own revision asked for (`02-atomic-list-compilation.md`).
        inputs: source.inputs(),
    };
    record.unread = artifact::Unread::default();

    // The body first and the artifact second, both durable, and only after the gates passed. The
    // artifact is the commit point, so a crash between them leaves the old artifact serving
    // (`02-atomic-list-compilation.md`).
    //
    // A write that fails does not stop the set becoming current in memory. Review argued the
    // other way: that returning the error and then publishing anyway contradicts the reason for
    // returning it. What the error is for is the record and the log, not the decision. A full disk
    // is not a reason to stop blocking what this pass just read and gated, and the cost of
    // publishing anyway is one fetch at the next start, because nothing usable is on disk. The
    // memory and the disk disagree until then, and the warning below is what says so.
    let state = roots.state.path.clone();
    let stored = compiled.clone();
    let written =
        tokio::task::spawn_blocking(move || store::publish(&state, &stored, &record, &body)).await;
    match written {
        Ok(Ok(_)) => {}
        Ok(Err(problem)) => tracing::warn!(
            source = source.id().as_str(),
            reason = %problem,
            "a blocklist source was read and not written to disk, so the next start fetches it \
             again"
        ),
        Err(error) => tracing::warn!(
            source = source.id().as_str(),
            reason = %error,
            "writing a blocklist source to disk did not finish"
        ),
    }

    (Outcome::Read(counts), Some(compiled))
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

/// The cheap gate: whether this body reads as a list at all.
///
/// It runs on the counts before the sets are sorted, so an HTML error page is refused without
/// being compiled. A candidate line is one that was meant to be a rule, so a file of comments
/// does not divide by nothing.
pub fn a_list(counts: &Counts) -> Result<(), String> {
    if counts.candidates == 0 {
        return Ok(());
    }
    // Multiplied rather than divided. `21 * 100 / 101` is 20, so a fifth and a bit passed a
    // gate set at a fifth. Found by review.
    let over = u64::from(counts.invalid) * 100
        > u64::from(counts.candidates) * u64::from(MAX_INVALID_PERCENT);
    if over {
        return Err(format!(
            "{} of its {} rule lines are not names, and a list is allowed \
             {MAX_INVALID_PERCENT} percent",
            counts.invalid, counts.candidates
        ));
    }
    Ok(())
}

/// The floor: whether this body holds enough block rules to be worth having.
///
/// It needs the compiled sets, because what counts is unique block rules rather than lines. A
/// source of nothing but allow rules blocks nothing, and counting every rule let one pass.
/// Found by review.
pub fn enough(counts: &Counts, rules: &Rules, origin: &Origin) -> Result<(), String> {
    let floor = match origin {
        Origin::Url(_) => MIN_RULES,
        Origin::Path(_) => MIN_RULES_FROM_A_FILE,
    };
    let blocks = u32::try_from(rules.block_rules()).unwrap_or(u32::MAX);
    if blocks < floor {
        return Err(format!(
            "it holds {blocks} block rules out of {} rules, and the fewest this source is \
             allowed is {floor}",
            counts.rules
        ));
    }
    Ok(())
}

/// One file source, read from inside the config root.
///
/// The path was checked when the revision was made, and a symbolic link can arrive after that
/// (`01-blocklist-engine.md`). So this opens every step again as it reads, rather than trusting
/// the earlier check.
///
/// One component at a time, each with `O_NOFOLLOW`, and each relative to the directory the last
/// step opened. That is what closes the race a check-then-open cannot: below the config root, no
/// step of the path is resolved twice, so there is no moment between a check and an open for a
/// link to arrive in. The version before this one looked at each step with `lstat` and then
/// opened the whole path, which a directory swapped in the meantime got past: the `lstat` and the
/// open both resolved through the new link, so they agreed with each other. Review found that,
/// and `openat` is what the design asked for (ADR-030).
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
) -> Result<(Vec<u8>, artifact::Local), Problem> {
    let file = open_inside(root, inside)?;
    let whole = root.join(inside);

    // The size and the modification time of the file that was opened, not of the path. A file
    // has no entity tag, so these are what a later pass compares to decide whether to read it
    // again (`02-atomic-list-compilation.md`). They come off the handle, so they describe the
    // bytes about to be read rather than whatever the path names now.
    let found = file.metadata().map_err(|error| {
        Problem::Unreachable(format!("{} does not read: {error}", whole.display()))
    })?;
    let local = artifact::Local {
        bytes: found.len(),
        modified: found
            .modified()
            .ok()
            .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .unwrap_or_default(),
    };

    let bytes = read_open(file, whole.as_path(), limit)?;
    Ok((bytes, local))
}

/// The file this path names, opened without following a link at any step.
#[cfg(unix)]
fn open_inside(root: &std::path::Path, inside: &std::path::Path) -> Result<std::fs::File, Problem> {
    use rustix::fs::{Mode, OFlags};

    let refused = |what: &std::path::Path, why: &str| {
        Problem::Unreachable(format!("{}: {why}", what.display()))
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
            return Err(Problem::Unreachable(format!(
                "{} holds a step that is not a name",
                inside.display()
            )));
        };
        walked.push(name);
        let found = std::fs::symlink_metadata(&walked).map_err(|error| {
            Problem::Unreachable(format!("{} does not read: {error}", walked.display()))
        })?;
        if found.file_type().is_symlink() {
            return Err(Problem::Unreachable(format!(
                "{} is a symbolic link, and a source file is a file inside the config root",
                walked.display()
            )));
        }
    }
    let file = std::fs::File::open(&walked).map_err(|error| {
        Problem::Unreachable(format!("{} does not read: {error}", walked.display()))
    })?;
    match file.metadata().map(|found| found.is_file()) {
        Ok(true) => Ok(file),
        _ => Err(Problem::Unreachable(format!(
            "{} is not a regular file",
            walked.display()
        ))),
    }
}

/// One open file, read with the bound a fetch has.
fn read_open(file: std::fs::File, path: &std::path::Path, limit: u64) -> Result<Vec<u8>, Problem> {
    use std::io::Read as _;

    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| {
            Problem::Unreachable(format!("{} does not read: {error}", path.display()))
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

/// One line per source, at the level its outcome deserves.
fn say(source: &Source, outcome: &Outcome) {
    let id = source.id().as_str();
    match outcome {
        Outcome::Read(counts) => tracing::info!(
            source = id,
            lines = counts.lines,
            rules = counts.rules,
            duplicates = counts.duplicates,
            ignored = counts.ignored,
            unsupported = counts.unsupported,
            invalid = counts.invalid,
            "read a blocklist source"
        ),
        Outcome::Unchanged => {
            tracing::debug!(source = id, "the source has not changed");
        }
        // "keeps what it had" is what this says once a compiled set is kept
        // (`02-atomic-list-compilation.md`). Nothing is kept yet, so the message does not
        // claim it. Found by review.
        Outcome::Refused(why) => tracing::warn!(
            source = id,
            reason = why.as_str(),
            "a blocklist source was refused"
        ),
        Outcome::Unreachable(why) => tracing::warn!(
            source = id,
            reason = why.as_str(),
            "a blocklist source could not be reached"
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn counts(lines: u32, candidates: u32, rules: u32, invalid: u32) -> Counts {
        Counts {
            lines,
            candidates,
            rules,
            duplicates: 0,
            ignored: lines.saturating_sub(candidates),
            unsupported: 0,
            invalid,
        }
    }

    /// One set of block rules, for the floor gate to count.
    fn blocks(names: &[&str]) -> Rules {
        let mut compiler = blocklist::Compiler::new(blocklist::Reading::default());
        for name in names {
            compiler
                .add(blocklist::Line::Block {
                    name: blocklist::Name::new(name.as_bytes()).expect("a name"),
                    subtree: true,
                })
                .expect("room for it");
        }
        compiler.finish().0
    }

    /// One set of allow rules and nothing else, which blocks nothing.
    fn allows(names: &[&str]) -> Rules {
        let mut compiler = blocklist::Compiler::new(blocklist::Reading::default());
        for name in names {
            compiler
                .add(blocklist::Line::Allow {
                    name: blocklist::Name::new(name.as_bytes()).expect("a name"),
                    subtree: true,
                })
                .expect("room for it");
        }
        compiler.finish().0
    }

    fn published() -> Origin {
        Origin::Url(String::from("https://example.com/l"))
    }

    fn ours() -> Origin {
        Origin::Path(std::path::PathBuf::from("blocklists/ours.txt"))
    }

    /// A real list reads as a list, and holds enough to be worth having.
    #[test]
    fn a_real_list_passes_the_gates() {
        let counts = counts(223_233, 223_220, 223_220, 0);
        assert!(a_list(&counts).is_ok());
        let names: Vec<String> = (0..200).map(|at| format!("n{at}.example.com")).collect();
        let rules = blocks(&names.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(enough(&counts, &rules, &published()).is_ok());
    }

    /// An HTML error page reads as invalid lines, and the share is what says so.
    #[test]
    fn a_body_that_is_not_a_list_is_refused() {
        let said = a_list(&counts(1000, 1000, 200, 800)).expect_err("not a list");
        assert!(said.contains("800"), "{said}");
        assert!(said.contains(&MAX_INVALID_PERCENT.to_string()), "{said}");
    }

    /// The share is a fifth, not a fifth rounded down. Dividing let 20.79 percent through.
    #[test]
    fn the_invalid_share_is_not_rounded_in_a_publisher_s_favour() {
        // 21 of 101 is 20.79 percent, which is more than 20.
        let said = a_list(&counts(101, 101, 80, 21)).expect_err("past the share");
        assert!(said.contains("21"), "{said}");
        // 20 of 100 is exactly the share, which is allowed.
        assert!(a_list(&counts(100, 100, 80, 20)).is_ok());
    }

    /// A published body that holds almost nothing compiles into a set that blocks nothing.
    #[test]
    fn a_published_body_with_too_few_rules_is_refused() {
        let counts = counts(10, 10, 10, 0);
        let rules = blocks(&["a.example.com"]);
        let said = enough(&counts, &rules, &published()).expect_err("too few");
        assert!(said.contains(&MIN_RULES.to_string()), "{said}");
    }

    /// A source of nothing but allow rules blocks nothing, whatever its rule count says.
    #[test]
    fn a_source_of_only_allow_rules_is_refused() {
        let names: Vec<String> = (0..200).map(|at| format!("n{at}.example.com")).collect();
        let rules = allows(&names.iter().map(String::as_str).collect::<Vec<_>>());
        let counts = counts(200, 200, 200, 0);
        let said = enough(&counts, &rules, &published()).expect_err("it blocks nothing");
        assert!(said.contains("0 block rules"), "{said}");
    }

    /// A file the operator wrote is not held to a publisher's floor. Three names they typed
    /// are three names they meant, and only an empty file is a mistake.
    #[test]
    fn a_file_source_holds_as_few_names_as_the_operator_wrote() {
        let wrote = counts(3, 3, 3, 0);
        assert!(enough(&wrote, &blocks(&["a.example.com"]), &ours()).is_ok());
        let empty = counts(2, 0, 0, 0);
        let said = enough(&empty, &blocks(&[]), &ours()).expect_err("nothing at all");
        assert!(said.contains("0 block rules"), "{said}");
    }

    /// A file of comments does not divide by nothing.
    #[test]
    fn a_body_of_comments_divides_by_nothing_and_reaches_the_floor() {
        let counts = counts(500, 0, 0, 0);
        assert!(a_list(&counts).is_ok(), "no candidate line is no share");
        let said = enough(&counts, &blocks(&[]), &published()).expect_err("no rules");
        assert!(said.contains("0 block rules"), "{said}");
    }

    /// A path source is read with the same bound a fetch has.
    #[test]
    fn a_file_source_is_read_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ours.txt"), "ads.example.com\n").unwrap();
        assert_eq!(
            read_source(dir.path(), std::path::Path::new("ours.txt"), 1024)
                .unwrap()
                .0,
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
        let body = std::fs::read(&published).expect("the fixture");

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

        let (outcome, compiled) = pass(None, source, &roots).await;
        let Outcome::Read(counts) = &outcome else {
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

        // The pass, which reads the file and writes the pair.
        let (outcome, compiled) = pass(None, &source, &roots).await;
        assert!(matches!(outcome, Outcome::Read(_)), "{outcome:?}");
        let compiled = compiled.expect("a compiled set");

        let paths = store::Paths::of(&roots.state.path, source.id());
        assert!(paths.body.exists(), "the body was not written");
        assert!(paths.artifact.exists(), "the artifact was not written");

        // The file in the config root goes, the way it would if somebody moved it. What is on
        // disk in the state root is what a start serves.
        std::fs::remove_file(root.join("blocklists/ours.txt")).unwrap();
        let found = store::held(&roots.state.path, source.id()).expect("a matched pair");
        assert_eq!(found.body, Some(names.into_bytes()));
        assert_eq!(found.artifact.inputs, source.inputs());
        assert_eq!(found.artifact.rules, compiled.rules);
        assert_eq!(found.artifact.record.url, "blocklists/ours.txt");
        assert!(
            found
                .artifact
                .record
                .local
                .is_some_and(|local| local.bytes > 0),
            "a file source records its size and time, which are what it has instead of an \
             entity tag"
        );
        assert!(found.artifact.record.fetched > 0);

        // And that pair is what a start publishes, under the id the configuration names. A start
        // does this before it binds a listener, so the sources come from the generation rather
        // than from anything published yet.
        let sources = Arc::new(ArcSwap::from_pointee(Sources::empty()));
        load(&roots, blocking.sources(), &sources).await;

        let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
        let serving = sources.load();
        let set = serving.get(&key).expect("the set the revision names");
        assert_eq!(set.counts.rules, 200);
        assert!(matches!(
            set.decide(&blocklist::Key::new([b"n7".as_slice(), b"example", b"com"]).unwrap()),
            blocklist::Decision::Blocked(_)
        ));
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
            read_source(root, std::path::Path::new("real/ours.txt"), 1024)
                .unwrap()
                .0,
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
            read_source(dir.path(), std::path::Path::new("./ours.txt"), 1024)
                .unwrap()
                .0,
            b"ads.example.com\n".to_vec()
        );

        std::fs::create_dir(dir.path().join("lists")).unwrap();
        std::fs::write(dir.path().join("lists/theirs.txt"), "more.example.net\n").unwrap();
        assert_eq!(
            read_source(dir.path(), std::path::Path::new("lists/./theirs.txt"), 1024)
                .unwrap()
                .0,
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
            read_source(dir.path(), std::path::Path::new("ours.txt"), 1024)
                .unwrap()
                .0,
            b"ads.example.com\n".to_vec(),
            "a hard link is the file, and the walk cannot see a second name for it"
        );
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
}
