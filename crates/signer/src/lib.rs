//! The private keys that sign the zones of this server.
//!
//! A [`SigningKey`] is made by [`SigningKey::generate`] or read from PKCS #8 by
//! [`SigningKey::from_pkcs8`]. It signs octets that the caller wrote (RFC 4034 section 3.1.8.1),
//! and gives the DNSKEY and DS data of its public part.
//!
//! A [`KeyFile`] is the set of keys of one zone with the text that a file holds. An [`Import`] is a
//! key that a person brings. A [`StoredKey`] is a [`zone::sign::ZoneKey`], so a run of `zone` signs
//! with it.
//!
//! A [`SeenServers`] is what the servers of a zone showed, and a [`ParentSeen`] what the servers of its
//! parent showed. They say whether an old key can go, and [`Lengths`] says how long to wait then.
//!
//! [`judge_rollover`] reads both for a rollover of a key, and gives the next [`RolloverStep`] or what it waits for.
//!
//! [`judge_first_ds`] reads them for a zone that has no DS yet, and says when the first one can go to
//! the parent.
//!
//! No method and no error of this crate gives a private octet. [`Pkcs8`] has no `Debug` and no
//! public read. The keys leave the crate by [`KeyFile::write_to`] alone, into a file that the
//! caller made. The crate opens, names, renames and syncs no file, and logs nothing.

mod base64;
mod crypto;
mod error;
mod evidence;
mod first_ds;
mod import;
mod input;
mod key;
mod key_file;
mod key_text;
pub mod pace;
mod pkcs8;
mod rollover;
mod zone_key;

pub use error::{
    DsError, ImportError, KeyError, KeyFileError, KeySetError, RolloverError, SignError, WriteError,
};
pub use evidence::{
    DsKeys, DsSet, Finding, KeysSeen, Lengths, Missing, Notice, ParentEvidence, ParentSeen,
    ParentServerSeen, SeenServers, SoaSeen, Word, ZoneAnswers,
};
pub use first_ds::{
    FIRST_DS_WAIT, FirstDs, FirstDsError, FirstDsFacts, FirstDsWait, ZoneSeen, active_zsk,
    first_ds_key, judge_first_ds,
};
pub use import::Import;
pub use key::{KeyRole, NewKeyAlgorithm, SigningAlgorithm, SigningKey};
pub use key_file::{KeyFile, KeyFileId, KeyFileVerdict, KeyMode, RolloverState, StoredKey};
pub use pkcs8::Pkcs8;
pub use rollover::{
    ClockSays, JudgedRollover, Need, NewKeyOrigin, NextStep, RolloverChoice, RolloverFacts,
    RolloverGoal, RolloverStage, RolloverStatement, RolloverStep, StatedFact, StepIdentity,
    WaitKind, Waited, can_choose_goal, judge_rollover, start_rollover,
};
pub use zone_key::signs;
