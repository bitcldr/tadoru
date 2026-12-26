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
use crate::key_file::KeyFile;
use crate::rollover::{ClockSays, StepIdentity, WaitKind, Waited};

/// How long the wait before the first DS is, for each zone: 4 days for the largest TTL that a signed
/// zone can have, and 3 days in which a resolver can serve an answer that is stale.
pub const FIRST_DS_WAIT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// What the servers of a zone showed at one look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneSeen {
    pub servers: SeenServers<ZoneAnswers>,
    /// The servers that said with authority that the zone has no DNSKEY set. Nobody signs that, and
    /// a cache can take it, so it can only make a wait longer.
    pub without_keys: Vec<SocketAddr>,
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

/// How far the first DS is, by one look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstDs {
    /// The DS must not go to the parent yet.
    Waits(FirstDsWait),
    /// The wait is over, and this look says nothing against it.
    Stands,
    /// The wait was over, and now a server shows the zone without the key. The parent does not name
    /// the key, so the whole wait runs again.
    GoesBack(FirstDsWait),
    /// These servers show the zone without the key, and the parent names the key already. No wait
    /// helps, so a person has to look at the servers.
    StandsAgainst(Vec<SocketAddr>),
}

/// The wait before the first DS, and what one look says for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstDsWait {
    about: StepIdentity,
    found: Finding,
    key: [u8; 32],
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
    let since = |brought| StepIdentity {
        file,
        brought,
        goal: None,
    };
    if facts.ready != Some(key) {
        // The serial stays that of the row, so a later version does not make an earlier look old.
        let about = match facts.running {
            Some(running) if running.file == file => since(running.brought),
            _ => since(facts.serving),
        };
        let shown = seen.servers.shows_keys(facts.file, about.brought, &[]);
        let found = against(shown, &seen.without_keys);
        return Ok(FirstDs::Waits(FirstDsWait { about, found, key }));
    }
    let gone = without(seen, named);
    if gone.is_empty() {
        return Ok(FirstDs::Stands);
    }
    if parent.servers.iter().any(|(_, seen)| names(seen, named)) {
        return Ok(FirstDs::StandsAgainst(gone));
    }
    let found = Finding {
        word: Word::OldAgain,
        missing: gone.into_iter().map(Missing::OtherKeys).collect(),
    };
    let about = since(facts.serving);
    Ok(FirstDs::GoesBack(FirstDsWait { about, found, key }))
}

/// `found` with the servers that have no DNSKEY set, each as one with another set.
fn against(mut found: Finding, without_keys: &[SocketAddr]) -> Finding {
    for &server in without_keys {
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
    let mut gone = seen.without_keys.clone();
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
/// not count: a record with a wrong one is there because a person put the key there.
fn names(seen: &ParentServerSeen, key: &Dnskey<'static>) -> bool {
    let ParentServerSeen::Names(set) = seen else {
        return false;
    };
    (set.records().iter())
        .any(|ds| ds.key_tag() == key.key_tag() && ds.algorithm() == key.algorithm())
}
