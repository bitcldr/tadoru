//! The report of the update check, and the slot that holds it with the epoch of the task that
//! writes it.
//!
//! The binary owns the task of the check, and only the binary writes the slot. `GET /api/info`
//! reads it. The epoch of the task and what its checks found are one value under one mutex. So a
//! compare of the epoch and a store are one step, and a task that a revision stopped cannot
//! publish, even where it reached its publish after the stop.
//!
//! Under the mutex, a caller does a compare, then a store, or one step of [`UpdateSlot::holding`].
//! Nobody awaits under it, waits for IO, or takes another lock of this server while holding it.
//! A step can take the internal locks of tokio, so a hold has no fixed bound of time.

use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::Serialize;
use tadoru_core::{Newest, Prereleases, UnixSeconds, Version};

/// Why the last check failed, as `reason` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpdateReason {
    /// Direct: the lookup failed, gave no address, or no address took the connection.
    Connect,
    /// Through a proxy: the proxy refused, or its credential could not go.
    Proxy,
    /// The TLS handshake failed, or the certificate does not name the feed.
    Tls,
    /// The 30 seconds of a page, or the 2 minutes of the check, ran out.
    Timeout,
    /// A 404 or a 3xx: a repository that moved, that is private, or that does not exist.
    Unavailable,
    /// GitHub limits the address: a 429, or a 403 that says so.
    Limit,
    /// Any other status, or an answer that does not read as HTTP.
    Status,
    /// A body that is not JSON, past 4 MiB, not an array, or that breaks after the head.
    Body,
    /// The running version does not read as a version, so no release can be compared with it. The
    /// check does not run.
    Version,
}

/// The newest counted release of a good check: its version, its link, whether it is newer than
/// the running version, and whether it is a pre-release by its tag or by the flag of the feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Latest {
    version: Version,
    url: String,
    newer: bool,
    prerelease: bool,
}

impl Latest {
    /// The release that `newest` names, with its link `url`, which the binary builds from the tag.
    #[must_use]
    pub fn new(newest: &Newest, url: String) -> Self {
        Self {
            version: newest.version().clone(),
            url,
            newer: newest.newer(),
            prerelease: newest.prerelease(),
        }
    }

    /// Its version.
    #[must_use]
    pub fn version(&self) -> &Version {
        &self.version
    }

    /// Whether it is higher than the running version.
    #[must_use]
    pub fn newer(&self) -> bool {
        self.newer
    }

    /// Whether it is a pre-release, by its tag or by the flag of the feed.
    #[must_use]
    pub fn prerelease(&self) -> bool {
        self.prerelease
    }
}

/// What one good check found: its wall time, and the newest counted release for each choice of
/// `update_prereleases`.
///
/// The running version does not change while a process runs, so these two picks are all that a
/// later change of the setting can ask of the set of the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    at: UnixSeconds,
    skip: Option<Latest>,
    count: Option<Latest>,
}

impl Found {
    /// A good check at `at`, whose newest release is `skip` where
    /// pre-releases do not count, and `count` where they do.
    #[must_use]
    pub fn new(at: UnixSeconds, skip: Option<Latest>, count: Option<Latest>) -> Self {
        Self { at, skip, count }
    }

    fn pick(&self, prereleases: Prereleases) -> Option<&Latest> {
        match prereleases {
            Prereleases::Skip => self.skip.as_ref(),
            Prereleases::Count => self.count.as_ref(),
        }
    }
}

/// The end of one check, which the task publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The check read the feed.
    Good(Found),
    /// The check failed at `at`.
    Failed {
        at: UnixSeconds,
        reason: UpdateReason,
    },
}

/// The epoch of one run of the task of the check. Only [`UpdateSlot::start`] and
/// [`UpdateSlot::restart`] make one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Epoch(u64);

/// A step or a publish of an epoch that is not the epoch of now. An epoch never comes back, so a
/// task that meets it has nothing more to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stale;

/// The state of the field `update` of `GET /api/info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// No check has ended yet.
    Waiting,
    /// The last check read the feed.
    Ok,
    /// The last check failed.
    Failed,
}

/// The field `update` of `GET /api/info`: what the update check found. Each state has its own
/// fields, and the others are absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Update {
    /// `waiting` before the first check, `ok` after a good check, `failed` after a failure.
    state: UpdateState,
    /// The end of the last check, good or failed, in seconds since 1970. Absent while `waiting`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    checked_at: Option<UnixSeconds>,
    /// The newest counted release of the last good check, without its `v`, such as `1.3.0-rc.1`.
    /// Absent where it found none, or where no check was good yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    latest: Option<String>,
    /// The page of that release on GitHub, built from its tag. Present with `latest`.
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    /// Whether `latest` is newer than the running version. `false` where a good check found no
    /// release. Absent where no check was good yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    newer: Option<bool>,
    /// Whether `latest` is a pre-release, by its tag or by the pre-release flag of GitHub. Present
    /// with `latest`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    prerelease: Option<bool>,
    /// The end of the last good check, in seconds since 1970, after a failure. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    good_at: Option<UnixSeconds>,
    /// Why the last check failed. Present while `failed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<UpdateReason>,
}

impl Update {
    /// The report before the first check ends.
    #[must_use]
    pub fn waiting() -> Self {
        Self {
            state: UpdateState::Waiting,
            checked_at: None,
            latest: None,
            url: None,
            newer: None,
            prerelease: None,
            good_at: None,
            reason: None,
        }
    }

    /// The fields of a good check: `latest`, `url`, `prerelease` and `newer`, or `newer: false` alone.
    fn found(state: UpdateState, checked_at: UnixSeconds, latest: Option<&Latest>) -> Self {
        Self {
            state,
            checked_at: Some(checked_at),
            latest: latest.map(|latest| latest.version.to_string()),
            url: latest.map(|latest| latest.url.clone()),
            newer: Some(latest.is_some_and(Latest::newer)),
            prerelease: latest.map(Latest::prerelease),
            ..Self::waiting()
        }
    }
}

/// The epoch of the task of the check and what its checks found, under one mutex.
#[derive(Debug, Default)]
pub struct UpdateSlot {
    inner: Mutex<Slot>,
}

#[derive(Debug, Default)]
struct Slot {
    epoch: u64,
    /// `None` while the check is off: nothing to show.
    on: Option<On>,
}

/// What the checks of the check that is on found.
#[derive(Debug)]
struct On {
    prereleases: Prereleases,
    /// The last good check, kept through the failures after it.
    good: Option<Found>,
    /// The last check, where it failed after `good`.
    failed: Option<(UnixSeconds, UpdateReason)>,
}

impl On {
    fn new(prereleases: Prereleases) -> Self {
        Self {
            prereleases,
            good: None,
            failed: None,
        }
    }

    /// The report, in one of its six shapes: waiting, a failure before any good check, or a good
    /// check with a newer release or with none, alone or with a failure after it.
    fn update(&self) -> Update {
        let good = self
            .good
            .as_ref()
            .map(|good| (good.at, good.pick(self.prereleases)));
        match (self.failed, good) {
            (None, None) => Update::waiting(),
            (None, Some((at, latest))) => Update::found(UpdateState::Ok, at, latest),
            (Some((at, reason)), None) => Update {
                state: UpdateState::Failed,
                checked_at: Some(at),
                reason: Some(reason),
                ..Update::waiting()
            },
            (Some((at, reason)), Some((good_at, latest))) => Update {
                checked_at: Some(at),
                good_at: Some(good_at),
                reason: Some(reason),
                ..Update::found(UpdateState::Failed, good_at, latest)
            },
        }
    }
}

impl UpdateSlot {
    /// A slot with the check off.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The check turns on with the choice `prereleases`: a new epoch, and nothing found yet.
    pub fn start(&self, prereleases: Prereleases) -> Epoch {
        let mut slot = self.lock();
        slot.on = Some(On::new(prereleases));
        slot.next_epoch()
    }

    /// A new task for a check that stays on, whose old task ended: a new epoch, and what the old
    /// one found stays, so the report does not change.
    pub fn restart(&self, prereleases: Prereleases) -> Epoch {
        let mut slot = self.lock();
        slot.on
            .get_or_insert_with(|| On::new(prereleases))
            .prereleases = prereleases;
        slot.next_epoch()
    }

    /// The check turns off: a new epoch that no task holds, and what it found goes.
    pub fn stop(&self) {
        let mut slot = self.lock();
        slot.on = None;
        slot.next_epoch();
    }

    /// A new choice of `update_prereleases` for the check that is on. The epoch stays, and the
    /// report picks again from the last good check, with no request.
    pub fn prefer(&self, prereleases: Prereleases) {
        if let Some(on) = self.lock().on.as_mut() {
            on.prereleases = prereleases;
        }
    }

    /// `step` under the lock, where `epoch` is the epoch of now. So once [`UpdateSlot::stop`]
    /// returns, no step of an older epoch starts.
    ///
    /// `step` makes only calls that do not block. It can take the internal locks of tokio, of its
    /// timer, its reactor and its blocking pool, and it can do the work of TLS on messages of the
    /// peer that already came. It never awaits, never waits for IO, and never takes a lock of this
    /// server. A reader of the report and the commit of a revision wait while it runs.
    ///
    /// # Errors
    ///
    /// [`Stale`] where the epoch moved, and `step` does not run.
    pub fn holding<R>(&self, epoch: Epoch, step: impl FnOnce() -> R) -> Result<R, Stale> {
        let slot = self.lock();
        match slot.epoch == epoch.0 && slot.on.is_some() {
            true => Ok(step()),
            false => Err(Stale),
        }
    }

    /// The end of a check of `epoch`, stored where `epoch` is the epoch of now, in the same step
    /// as the compare. Gives the newest release that the report shows after it, for the log.
    ///
    /// # Errors
    ///
    /// [`Stale`] where the epoch moved, and nothing is stored.
    pub fn publish(&self, epoch: Epoch, outcome: Outcome) -> Result<Option<Latest>, Stale> {
        let mut slot = self.lock();
        if slot.epoch != epoch.0 {
            return Err(Stale);
        }
        #[cfg(test)]
        tests::between_compare_and_store(&self.inner);
        let Some(on) = slot.on.as_mut() else {
            return Err(Stale);
        };
        match outcome {
            Outcome::Good(found) => {
                on.good = Some(found);
                on.failed = None;
            }
            Outcome::Failed { at, reason } => on.failed = Some((at, reason)),
        }
        Ok(on
            .good
            .as_ref()
            .and_then(|good| good.pick(on.prereleases))
            .cloned())
    }

    /// The field `update` for a reader whose snapshot has `update_check` set to `enabled`.
    ///
    /// `None` where it is off. Where it is on and the slot holds nothing, `waiting`: the commit of a
    /// revision that turns the check off clears the slot before the pointer of the snapshot moves,
    /// so a reader can load the old snapshot and then the cleared slot.
    #[must_use]
    pub fn update(&self, enabled: bool) -> Option<Update> {
        if !enabled {
            return None;
        }
        let slot = self.lock();
        Some(slot.on.as_ref().map_or_else(Update::waiting, On::update))
    }

    /// The lock. Nothing under it panics, and each step leaves the value whole, so the value of a
    /// lock that a panic poisoned is still right.
    fn lock(&self) -> MutexGuard<'_, Slot> {
        #[cfg(test)]
        tests::count_lock();
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Slot {
    /// A new epoch. 2^64 starts and stops do not happen, so the epoch never wraps to an old one.
    fn next_epoch(&mut self) -> Epoch {
        self.epoch = self.epoch.wrapping_add(1);
        Epoch(self.epoch)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
