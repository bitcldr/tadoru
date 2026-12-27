//! When the first DS of a zone can go to its parent.
//!
//! A validator that has the DS and gets "no DNSKEY set" takes the zone for bogus. So each server of
//! the zone shows the DNSKEY set first, signed by the key that the DS names. Then a wait goes by
//! until no cache holds an answer of the unsigned zone.

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{Dnskey, RData, Serial};

use crate::crypto;
use crate::error::DsError;
use crate::evidence::{Finding, Missing, ParentServerSeen, SeenServers, Word, ZoneAnswers};
use crate::key::KeyRole;
use crate::key_file::{KeyFile, RolloverState};
use crate::rollover::{ClockSays, StepIdentity, WaitKind, Waited};

/// How long the wait before the first DS is, for each zone: 4 days for the largest TTL that a signed
/// zone can have, and 3 days in which a resolver can serve an answer that is stale.
pub const FIRST_DS_WAIT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// What the servers of a zone showed at one look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneSeen {
    pub servers: SeenServers<ZoneAnswers>,
    /// The servers that said with authority that the zone has no DNSKEY set, or that gave a set that
    /// no key of the key file signed. Nobody can vouch for that, and a cache can take it, so it can
    /// only make a wait longer.
    pub without_key: Vec<SocketAddr>,
}

/// What stands in the store for the first DS of one zone.
#[derive(Debug, Clone, Copy)]
pub struct FirstDsFacts<'a> {
    pub file: &'a KeyFile,
    /// The key with which the first wait ended, as [`first_ds_key`] names it.
    pub ready: Option<[u8; 32]>,
    /// What the running wait is about, `None` where none runs.
    pub running: Option<StepIdentity>,
    /// The serial of the version in force.
    pub serving: Serial,
}

/// How far the first DS is, by one look. While a rollover of a ZSK runs, its wait has the one row
/// for a wait of the DNSKEY set. No wait of the first DS is written then: it begins after the
/// rollover, and the state shows that the DS must wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstDs {
    /// The DS must not go to the parent yet.
    Waits(FirstDsWait),
    /// The wait is over, and this look says nothing against it.
    Stands,
    /// The wait was over, and now a server shows the zone without the key. So the key is not ready
    /// any more, and the whole wait runs again. In a rollover of a ZSK, only the first of these
    /// happens at once.
    GoesBack(FirstDsWait),
}

/// The wait before the first DS, and what one look says for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstDsWait {
    about: StepIdentity,
    found: Finding,
    key: [u8; 32],
    parent_names_key: bool,
}

impl FirstDsWait {
    /// What the wait is about. A row with another value is of another wait.
    pub fn about(&self) -> StepIdentity {
        self.about
    }

    pub fn length(&self) -> Duration {
        FIRST_DS_WAIT
    }

    pub fn word(&self) -> Word {
        self.found.word
    }

    /// Each server that does not confirm.
    pub fn missing(&self) -> &[Missing] {
        &self.found.missing
    }

    /// Whether the parent names the key already. The DS is there too early, or a server went back, so
    /// a person has to know which servers do not confirm.
    pub fn parent_names_key(&self) -> bool {
        self.parent_names_key
    }

    /// The key that is ready where `waited` is this wait and it is over at this look, as
    /// [`first_ds_key`] names it.
    pub fn ends(&self, waited: &Waited) -> Option<[u8; 32]> {
        let is_over = self.found.word == Word::Confirms
            && waited.kind == WaitKind::Dnskey
            && waited.about == self.about
            && waited.length == FIRST_DS_WAIT
            && waited.proved >= FIRST_DS_WAIT
            && waited.clock == ClockSays::MayEnd;
        is_over.then_some(self.key)
    }
}

/// Why no first DS is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FirstDsError {
    /// The zone has two keys that a DS can name, so the notice of the rollover says what the parent
    /// needs.
    #[error("a rollover of the key that the parent names runs")]
    Rollover,
    #[error(transparent)]
    Ds(#[from] DsError),
}

/// The one key of `file` that is not a ZSK.
fn named(file: &KeyFile) -> Result<&Dnskey<'static>, FirstDsError> {
    let mut keys = file.keys().iter().map(|key| key.key());
    let mut own = keys.by_ref().filter(|key| key.role() != KeyRole::Zsk);
    match (own.next(), own.next()) {
        (Some(key), None) => Ok(key.dnskey()),
        _ => Err(FirstDsError::Rollover),
    }
}

/// The SHA-256 digest of the DNSKEY data of `key`.
fn digest(key: &Dnskey<'static>) -> Result<[u8; 32], FirstDsError> {
    let mut data = Vec::new();
    RData::Dnskey(key.clone())
        .write_canonical(&mut data)
        .map_err(|_| DsError::NotWritten)?;
    Ok(crypto::sha256(&data))
}

/// The key of `file` that the first DS names, as the SHA-256 digest of its DNSKEY data.
///
/// # Errors
///
/// [`FirstDsError`] where a rollover of such a key runs.
pub fn first_ds_key(file: &KeyFile) -> Result<[u8; 32], FirstDsError> {
    digest(named(file)?)
}

/// The ZSK of `file` that signs the zone, as the SHA-256 digest of its DNSKEY data. `None` for a file
/// with one key for all.
pub fn active_zsk(file: &KeyFile) -> Option<[u8; 32]> {
    let mut keys = file.keys().iter();
    let active =
        keys.find(|key| key.key().role() == KeyRole::Zsk && key.state() == RolloverState::Active)?;
    digest(active.key().dnskey()).ok()
}

/// Judge one look for the first DS of a zone. Each look is judged, also after the wait is over: a
/// server can come back with an old copy of the zone before a person gives the DS to the parent.
///
/// # Errors
///
/// [`FirstDsError`] where a rollover of the key that a DS names runs.
pub fn judge_first_ds(
    facts: &FirstDsFacts<'_>,
    seen: &ZoneSeen,
    parent: &SeenServers<ParentServerSeen>,
) -> Result<FirstDs, FirstDsError> {
    let named = named(facts.file)?;
    let key = digest(named)?;
    let file = facts.file.identity();
    let wait = |brought, found| FirstDsWait {
        about: StepIdentity {
            file,
            brought,
            goal: None,
        },
        found,
        key,
        parent_names_key: (parent.servers.iter()).any(|(_, seen)| names(seen, named)),
    };
    if facts.ready != Some(key) {
        // The serial stays that of the row, so a later version does not make an earlier look old. A
        // zone whose serial went back never comes to that serial, so it begins a wait of its own.
        let is_before = |brought| facts.serving == brought || facts.serving.is_ahead_of(brought);
        let brought = match facts.running {
            Some(running) if running.file == file && is_before(running.brought) => running.brought,
            _ => facts.serving,
        };
        let shown = seen.servers.shows_keys(facts.file, brought, &[]);
        let found = against(shown, &seen.without_key);
        return Ok(FirstDs::Waits(wait(brought, found)));
    }
    let gone = without(seen, named);
    if gone.is_empty() {
        return Ok(FirstDs::Stands);
    }
    // Also where the parent names the key: the person can take the DS back, and a cache still holds
    // what this look saw.
    let found = Finding {
        word: Word::OldAgain,
        missing: gone.into_iter().map(Missing::OtherKeys).collect(),
    };
    Ok(FirstDs::GoesBack(wait(facts.serving, found)))
}

/// `found` with the servers that show the zone without the key, each as one with another set.
fn against(mut found: Finding, without_key: &[SocketAddr]) -> Finding {
    for &server in without_key {
        found.word = Word::OldAgain;
        found.missing.retain(|one| *one != Missing::Silent(server));
        let old = Missing::OtherKeys(server);
        if !found.missing.contains(&old) {
            found.missing.push(old);
        }
    }
    found
}

/// The servers from which a cache can take an answer that does not fit a DS of `key`: "no DNSKEY
/// set", or a set that `key` is not in or did not sign. A serial does not count, because a server
/// that is one version behind has the key. Another ZSK in the set does not count for the same
/// reason.
fn without(seen: &ZoneSeen, key: &Dnskey<'static>) -> Vec<SocketAddr> {
    let mut gone = seen.without_key.clone();
    for (server, answers) in &seen.servers.servers {
        let lacks = (answers.keys.as_ref())
            .is_some_and(|set| !set.keys.contains(key) || !set.signed_by.contains(key));
        if lacks && !gone.contains(server) {
            gone.push(*server);
        }
    }
    gone
}

/// Whether a server of the parent gives a DS with the tag and the algorithm of `key`. The digest does
/// not count: this decides only whether a person gets a warning, and one with a wrong digest needs it
/// too.
fn names(seen: &ParentServerSeen, key: &Dnskey<'static>) -> bool {
    let ParentServerSeen::Names(set) = seen else {
        return false;
    };
    (set.records().iter())
        .any(|ds| ds.key_tag() == key.key_tag() && ds.algorithm() == key.algorithm())
}
