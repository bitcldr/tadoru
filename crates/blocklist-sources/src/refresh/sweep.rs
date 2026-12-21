//! The named steps of `keep_current`, the sweep that keeps every blocklist source current.
//!
//! Each step is one part of a sweep, in the order `keep_current` calls them, and each is
//! synchronous: every await of the sweep stays in `keep_current`, and each step runs between two
//! of them. A tracing event here names the target `blocklist_sources::refresh`, the target it had
//! in `refresh.rs`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use blocklist::{Compiled, Sources, gate, record};
use settings::Live;
use settings::blocking::{Blocking, Source};

use super::{
    Bodies, INTERVAL, NextRead, NextReads, NotTheFile, Outcome, RETRY, Unread, Warned, attempt_of,
    declared_expiry, ended, interval_for, kept, keys, lasting_kind, names_as_read, next, same_body,
    say,
};
use crate::arrived::ArrivedAt;
use crate::fetch::{Password, Problem, Way};
use crate::store;

/// When each source is next due, by id.
pub(super) type Due = std::collections::BTreeMap<blocklist::SourceId, NextRead>;

/// Publish `due` to `next_reads`, so a route says when the next read is.
pub(super) fn publish(next_reads: &ArcSwap<NextReads>, due: &Due) {
    next_reads.store(Arc::new(NextReads(due.clone())));
}

/// The one snapshot of a sweep: the revision it is for, its blocking settings, the way of its
/// fetches, and its sources.
pub(super) fn read_revision(live: &Live, password: &Password) -> (u64, Blocking, Way, Vec<Source>) {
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
    (running.value(), blocking, way, sources)
}

/// The deadlines of a list file that did not read under another revision than `running` go.
pub(super) fn drop_unread_elsewhere(due: &mut Due, running: u64, next_reads: &ArcSwap<NextReads>) {
    // A deadline set after a list file that did not read stands for its revision alone, so
    // under another one the route no longer shows it, and the loop of keep_current reads the
    // source.
    if due
        .values()
        .any(|next| next.unread_in.is_some_and(|unread| unread != running))
    {
        due.retain(|_, next| next.unread_in.is_none_or(|unread| unread == running));
        publish(next_reads, due);
    }
}

/// The records of the sweep: what is on disk, `stored`, with anything newer that memory holds
/// kept, the age of the content of the first sweep from `loaded`, and published to `reported`.
pub(super) fn merged_records(
    reported: &ArcSwap<record::Records>,
    stored: record::Records,
    loaded: &ArrivedAt,
    first_sweep: &mut bool,
) -> record::Records {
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
    if *first_sweep {
        for (id, attempt) in &mut records {
            attempt.content_at = loaded.get(id).map(|at| at.value());
        }
        *first_sweep = false;
    }
    // Published before the first pass of this run, so the health line and the gauges carry what
    // the run before it found rather than nothing until a source finishes. Found by review.
    reported.store(Arc::new(records.clone()));
    records
}

/// Whether `source` waits for a deadline that stands, so the sweep leaves it alone.
pub(super) fn not_due(due: &Due, source: &Source, limits: gate::Limits, running: u64) -> bool {
    // A source that is not due yet is left alone. The comparison is against the clock now
    // rather than against the time this sweep started: an earlier source's fetch can take
    // longer than a later source's interval, and reading the old instant skipped that
    // later source for a whole round. Found by review.
    //
    // A deadline belongs to the settings it was set under. Where the URL or the compile
    // settings changed, the source is due now, because the old deadline was for the old
    // address. Waiting a day to fetch a URL somebody just fixed is the bug review found
    // here.
    if let Some(deadline) = due.get(source.id())
        && deadline.at > tokio::time::Instant::now()
        && deadline.stands_for(source, limits)
        && deadline.unread_in.is_none_or(|unread| unread == running)
    {
        return true;
    }
    false
}

/// What a pass left, or `None` where it left no outcome: a pass that a revision overtook at the
/// admission of its fetch waits the delay of a retry, and a list file of a revision that no
/// longer runs keeps no deadline.
pub(super) fn settled(
    live: &Live,
    running: u64,
    passed: Result<(Outcome, Option<Compiled>), Unread>,
    source: &Source,
    limits: gate::Limits,
    due: &mut Due,
    next_reads: &ArcSwap<NextReads>,
) -> Option<(Outcome, Option<Compiled>)> {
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
            target: "blocklist_sources::refresh",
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
        publish(next_reads, due);
        return None;
    }
    // A list file that did not read under a revision that no longer runs. The source keeps
    // no deadline, so the sweep of the revision that runs reads it again.
    let Some((outcome, compiled)) = kept(live, running, passed) else {
        tracing::debug!(
            target: "blocklist_sources::refresh",
            source = source.id().as_str(),
            "a list file of a revision that no longer runs did not read, so it is read \
             again under the one that runs"
        );
        // The deadline this removes is behind the clock, or no longer stands for the
        // source, so no route showed it. The publish keeps the map the same as `due`.
        due.remove(source.id());
        publish(next_reads, due);
        return None;
    };
    Some((outcome, compiled))
}

/// When `source` is next due after `outcome`, published, and how long the source waits: its
/// interval, or the retry of a host that did not answer.
pub(super) fn scheduled(
    source: &Source,
    blocking: &Blocking,
    outcome: &Outcome,
    limits: gate::Limits,
    running: u64,
    due: &mut Due,
    next_reads: &ArcSwap<NextReads>,
) -> Duration {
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
    let every = match matches!(*outcome, Outcome::Unreachable(kind, _) if !lasting_kind(kind)) {
        true => RETRY,
        false => interval_for(source, blocking, declared_expiry(outcome)),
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
    publish(next_reads, due);
    tracing::debug!(
        target: "blocklist_sources::refresh",
        source = source.id().as_str(),
        minutes = every.as_secs() / 60,
        declared = ?declared_expiry(outcome),
        "when this blocklist source is read again"
    );
    every
}

/// Publish the set of a pass where the configuration still names `source` as the pass read it.
/// `false`, with its line, where the configuration moved on, so nothing is kept for it.
pub(super) fn made_current(
    live: &Live,
    held: &ArcSwap<Sources>,
    source: &Source,
    limits: gate::Limits,
    outcome: &Outcome,
    compiled: &mut Option<Compiled>,
    warned: &Warned,
) -> bool {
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
    let publishing = matches!(outcome, Outcome::Read { .. } | Outcome::Unchanged { .. });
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
            target: "blocklist_sources::refresh",
            source = source.id().as_str(),
            "a source finished after the configuration moved on, so nothing was kept for it"
        );
        say(source, outcome, warned);
        return false;
    }
    true
}

/// The record of the pass over `source`, its count, and the records narrowed to `sources` and
/// published to `reported`.
pub(super) fn record_pass(
    records: &mut record::Records,
    bodies: &mut Bodies,
    sources: &[Source],
    source: &Source,
    outcome: &Outcome,
    every: Duration,
    reported: &ArcSwap<record::Records>,
) {
    let duplicate_of = same_body(bodies, source, outcome);

    // One record per source per pass, whatever happened. It is what an operator reads when
    // a list stops working: when this server last asked, what happened, and which body it
    // refused.
    let attempt = attempt_of(
        source,
        outcome,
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
}

/// The warning of a write of the record of attempts that failed or did not finish.
pub(super) fn said_written(written: Result<Result<(), Problem>, tokio::task::JoinError>) {
    match written {
        Ok(Ok(())) => {}
        Ok(Err(problem)) => tracing::warn!(
            target: "blocklist_sources::refresh",
            reason = %problem,
            "the record of blocklist attempts was not written"
        ),
        Err(error) => tracing::warn!(
            target: "blocklist_sources::refresh",
            reason = %ended(&error),
            "writing the record of blocklist attempts did not finish"
        ),
    }
}

/// At the end of a sweep, the sets that no source of the revision names stop answering. The ids
/// the revision names come back.
pub(super) fn narrowed_sets(live: &Live, held: &ArcSwap<Sources>) -> Vec<blocklist::SourceId> {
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
    named
}

/// Delete the files of each source that the revision of now does not name, on a blocking thread,
/// and give their ids.
pub(super) fn forget_left(reading: &Live, state: &Path) -> Vec<blocklist::SourceId> {
    let snapshot = reading.snapshot();
    let keeping: Vec<blocklist::SourceId> = snapshot
        .blocking
        .sources()
        .iter()
        .map(|source| source.id().clone())
        .collect();
    drop(snapshot);
    store::forget_unnamed(state, &keeping)
}

/// The line of each source whose files went, and the deadlines and the words of the log narrowed
/// to the sources of `named`.
pub(super) fn forgotten(
    gone: Result<Vec<blocklist::SourceId>, tokio::task::JoinError>,
    named: &[blocklist::SourceId],
    due: &mut Due,
    next_reads: &ArcSwap<NextReads>,
    warned: &Warned,
) {
    match gone {
        Ok(gone) => {
            for id in gone {
                tracing::info!(
                    target: "blocklist_sources::refresh",
                    source = id.as_str(),
                    "a blocklist source left the configuration, so its files went with it"
                );
                due.remove(&id);
            }
        }
        Err(error) => tracing::warn!(
            target: "blocklist_sources::refresh",
            reason = %ended(&error),
            "deleting the files of sources that left did not finish"
        ),
    }
    due.retain(|id, _| named.contains(id));
    publish(next_reads, due);
    // Here, beside the deadlines, so a source that left is forgotten also in a sweep where no
    // source was due.
    warned.retain(named);
}

/// The records of sources that left, narrowed and published. `true` where one went, so the
/// records are written.
pub(super) fn narrowed_records(
    records: &mut record::Records,
    named: &[blocklist::SourceId],
    reported: &ArcSwap<record::Records>,
) -> bool {
    // The record of a source that left goes with its files. Narrowing happens inside the loop
    // as well, beside each write, and a sweep where no source was due never enters that loop.
    // So a source removed while nothing else was due would keep its record until the next
    // source came due.
    if records.keys().any(|id| !named.contains(id)) {
        records.retain(|id, _| named.contains(id));
        reported.store(Arc::new(records.clone()));
        return true;
    }
    false
}

/// The wait of the sweep, until the deadline that comes first.
pub(super) fn until_due(due: &Due) -> Duration {
    // How long until the first source is due. From the deadlines themselves rather than from a
    // number this sweep carried, so the work the sweep did comes off the wait: a 70-minute pass
    // over a source read hourly used to start again 130 minutes later. Found by review.
    //
    // No jitter here. Every deadline already carries its own, and jittering the sleep as well
    // added a second helping of up to a tenth. A configuration with no source at all has no
    // deadline to wait for, and a revision wakes this task anyway, so it waits the whole day.
    let now = tokio::time::Instant::now();
    due.values()
        .map(|deadline| deadline.at.saturating_duration_since(now))
        .min()
        .unwrap_or(INTERVAL)
}
