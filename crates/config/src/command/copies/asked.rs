//! A load and a check that the refresh task of a secondary asks for, with what it decides under
//! the lock of the applier: whether the try still holds, and the deadline of the copy from the
//! bounds of the revision in force then.
//!
//! The try reads the answer of its primary before the lock, and can wait a long time for the
//! lock behind another load. A revision can land in that wait and change the bounds, take the
//! zone away and make it again, and the time of the try can end. So the task hands in the value
//! of EDNS EXPIRE as the primary gave it, and a question that the lock asks before anything is
//! written: [`CopyAsk::holds`].

use std::net::SocketAddr;
use std::time::SystemTime;
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use zone::ZoneId;
use zone::copy::CopyTimers;
use zone_store::secondary_copies::Checked;

use super::{
    CheckDone, CheckRefused, Committed, CopyLoad, CopyLoaded, Ended, HeldCopy, LoadRefused,
};
use crate::command::applying::Purpose;
use crate::command::journal::book::ChannelTurn;
use crate::command::{Locked, ZonesHandle};
use settings::live::Snapshot;

/// What the task answers when the lock asks whether its try still holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskHolds {
    /// The try is within its time, and the zone is the one that it started for.
    Holds,
    /// The time of the try ended.
    Late,
    /// The zone left the task and came back as another zone while the try ran.
    Left,
}

/// What the task of a secondary adds to a load or a check that it asks for.
pub struct CopyAsk {
    /// The seconds of EDNS EXPIRE in the answer of the primary, or `None`. The deadline of the
    /// copy is computed from it under the lock, with the bounds of the revision in force then.
    pub expire: Option<u32>,
    /// The generation of the zone that the try started for ([`ZonesHandle::secondary_book`]). A
    /// zone that left and came back since has another, and the lock refuses the try with
    /// [`LoadRefused::Left`].
    pub generation: u64,
    /// Whether the try still holds, which the lock asks before anything is written.
    pub holds: Box<dyn Fn() -> AskHolds + Send + Sync>,
    /// The TSIG key that the try signed each query with, in lower case, or `None` where it signed
    /// none. The lock refuses a try whose key is not the `primary_key` in force, as
    /// [`LoadRefused::KeyChanged`].
    pub key: Option<dns_proto::Name<'static>>,
    /// The key turn of the zone that the try read when it started ([`SecondaryBook::key_turn`]).
    /// The lock refuses a try whose turn moved since, as [`LoadRefused::KeyChanged`]: a revision
    /// changed the key, also to another and back, or turned the zone off or on with a key.
    pub key_turn: u64,
    /// The channel turn of the zone that the try read when it started
    /// ([`SecondaryBook::channel_turn`]). The lock refuses a try whose turn moved since, as
    /// [`LoadRefused::ChannelChanged`]: a revision changed how the zone asks its primaries, also to
    /// TLS and back.
    pub channel_turn: u64,
    /// Whether the zone of the try is a secondary catalog zone. Another role in force refuses the
    /// load and the check as [`LoadRefused::Role`]: a change of the kind moves no other turn.
    pub catalog: bool,
    /// Whether what the parent of the zone proved about the copy still stands, where the try asked
    /// it. The lock asks it, so it reads no network. `None` where the copy needs no such word.
    pub parent: Option<ParentWord>,
}

/// What the parent of a zone proved about a copy.
pub struct ParentWord {
    /// Whether it still stands.
    pub stands: Box<dyn Fn() -> bool + Send + Sync>,
    /// Whether the keys that the parent names proved the ZONEMD that the digest of the copy
    /// matched.
    pub authenticated: bool,
}

impl std::fmt::Debug for CopyAsk {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("CopyAsk")
            .field("expire", &self.expire)
            .finish_non_exhaustive()
    }
}

impl CopyAsk {
    /// The refusal where the try signed with another key than the `primary_key` of `secondary`,
    /// the zone of the revision in force, or where `turn`, the key turn of the zone in force, is
    /// not the one that the try read: a copy taken unsigned, or under another key, never loads or
    /// moves a deadline once a revision names a key, and nor does a try that a change of the key
    /// crossed.
    pub(super) fn key_refusal(
        &self,
        secondary: &settings::zones::SecondaryZone,
        turn: u64,
    ) -> Result<(), LoadRefused> {
        match secondary.primary_key() == self.key.as_ref() && turn == self.key_turn {
            true => Ok(()),
            false => Err(LoadRefused::KeyChanged {
                tried: self.key.clone(),
                in_force: secondary.primary_key().cloned(),
            }),
        }
    }

    /// The refusal where `turn`, the channel turn of the zone in force, is not the one that the try
    /// read: a plain try that a switch to TLS or QUIC crossed never loads and moves no deadline.
    pub(super) fn channel_refusal(&self, turn: u64) -> Result<(), LoadRefused> {
        match turn == self.channel_turn {
            true => Ok(()),
            false => Err(LoadRefused::ChannelChanged),
        }
    }

    /// The refusal where the role of `secondary`, the zone of the revision in force, is not the one
    /// that the try had.
    pub(super) fn role_refusal(
        &self,
        secondary: &settings::zones::SecondaryZone,
    ) -> Result<(), LoadRefused> {
        match secondary.is_catalog() == self.catalog {
            true => Ok(()),
            false => Err(LoadRefused::Role),
        }
    }

    /// The refusal where the copy of the load `needs` the word of its parent and the try has none,
    /// or where that word no longer stands.
    pub(super) fn parent_refusal(&self, needs: bool) -> Result<(), LoadRefused> {
        match &self.parent {
            Some(word) if !(word.stands)() => Err(LoadRefused::ParentMoved),
            None if needs => Err(LoadRefused::ParentUnasked),
            _ => Ok(()),
        }
    }

    /// The refusal where the try no longer holds.
    pub(super) fn refusal(&self) -> Result<(), LoadRefused> {
        match (self.holds)() {
            AskHolds::Holds => Ok(()),
            AskHolds::Late => Err(LoadRefused::Late),
            AskHolds::Left => Err(LoadRefused::Left),
        }
    }

    /// The refusal where the zone `id` of `published`, the revision in force under the lock, is
    /// of another generation than the one that the try started for, or is turned off: the task
    /// follows no zone that is off, and a try that started before the zone turned off changes
    /// nothing. The generation and the copy stay.
    pub(super) fn generation_refusal(
        &self,
        locked: &Locked<'_>,
        published: &Snapshot,
        id: &ZoneId,
    ) -> Result<(), LoadRefused> {
        match locked.zone_book().generation_of(published, id) {
            Some((_, generation)) if generation == self.generation => {}
            _ => return Err(LoadRefused::Left),
        }
        match super::served_zone(published, id).is_some_and(zone::Zone::enabled) {
            true => Ok(()),
            false => Err(LoadRefused::Off),
        }
    }
}

/// What the book of the applier holds of a secondary zone: its copy, and its generation, the
/// revision since which it has been a secondary at its apex.
#[derive(Debug, Clone)]
pub struct SecondaryBook {
    pub copy: Option<HeldCopy>,
    pub generation: u64,
    /// The key turn of the zone: the revision that last changed its `primary_key`, or turned it
    /// off or on with a key, and 0 where none did since the start. A try carries it in its
    /// [`CopyAsk::key_turn`], and a change of it starts a try at once.
    pub key_turn: u64,
    /// The channel turn of the zone: a value that moves at each revision that changes how it asks
    /// its primaries, and 0 where none did since the start. A try carries it in its
    /// [`CopyAsk::channel_turn`], and a change of it starts a try at once. Where the channel that
    /// the caller asks over is not the one noted for the zone, or a publish that unwound left the
    /// zone unsettled, a turn that no cell holds, so no send of the try passes its gate.
    pub channel_turn: u64,
    /// The cell of the channel turn, which each later revision moves, for the gate of each send of
    /// a try ([`ChannelTurn::now`]).
    pub channel_cell: ChannelTurn,
}

/// A check of the copy that worked, as the task asks for it: the serial that the primary holds,
/// the primary, the moment of the check, and the value of `zonemd` of the try.
#[derive(Debug)]
pub struct CheckAsk {
    pub serial: Serial,
    pub from: SocketAddr,
    pub at: SystemTime,
    pub ask: CopyAsk,
    pub zonemd: settings::zones::ZonemdPolicy,
}

impl ZonesHandle<'_> {
    /// What the book holds of the secondary zone `id`, read in one hold of the lock of the
    /// applier: its copy, and its generation in the revision in force then. `snapshot` is the
    /// revision that the caller follows, which can be older, and `asked` the channel that its try
    /// asks the primaries over, from the same zone of `snapshot`: `None` for plain primaries.
    /// The generation counts only where the revision in force holds the zone at the apex that
    /// `snapshot` gives it, so a caller never takes the generation of a zone at another apex for
    /// its own. The channel turn counts only where `asked` is the channel noted for the zone
    /// ([`SecondaryBook::channel_turn`]). `None` where the revision in force holds no such zone,
    /// or the applier is closed. A read writes no generation of the snapshot that it is given.
    /// Only the seed of the first read after a start, from the revision in force, writes.
    pub fn secondary_book(
        self,
        snapshot: &Snapshot,
        id: &ZoneId,
        asked: Option<&settings::zones::EncryptedPrimaries>,
    ) -> Option<SecondaryBook> {
        let applying = self.manager.hold_for(Purpose::Read).ok()?;
        let locked = applying.locked();
        let published = self.manager.live.as_ref()?.snapshot();
        let (apex, generation) = locked.zone_book().generation_of(&published, id)?;
        let followed = super::served_zone(snapshot, id)?.apex();
        // A try whose channel a publish since its snapshot changed, or of a zone that a publish
        // which unwound left unsettled, gets a turn that no cell holds.
        let (channel_turn, channel_cell) = locked.zone_book().channel_grant(&published, id, asked);
        if !followed.wire().eq_ignore_ascii_case(apex.wire()) {
            return None;
        }
        Some(SecondaryBook {
            copy: locked.held_copy(id),
            generation,
            key_turn: locked.zone_book().key_turn_of(&published, id),
            channel_turn,
            channel_cell,
        })
    }

    /// [`ZonesHandle::load_copy`] for the refresh task. Under the lock, before anything is
    /// written, the load asks `ask` whether the try holds, then sets the deadline of the copy
    /// from the expire of its SOA after the clamps of the bounds in force and from the EDNS
    /// EXPIRE of `ask`, at the time of the transfer, and puts it in the header of the staged copy
    /// (`Staged::set_expires`). The `expires` of `load` counts for nothing.
    ///
    /// # Errors
    ///
    /// As [`ZonesHandle::load_copy`], and [`LoadRefused::Late`] or [`LoadRefused::Left`] where the
    /// try no longer holds, and [`LoadRefused::Off`] where the zone is turned off in the revision
    /// in force. A header that does not take the deadline is [`LoadRefused::Source`].
    ///
    /// The answer holds the copy that the book holds after the load, whose cell is the one that
    /// the zone answers by.
    pub fn load_copy_asked(
        self,
        load: CopyLoad,
        ask: &CopyAsk,
        now: UnixSeconds,
    ) -> Result<Committed<CopyLoaded>, LoadRefused> {
        match self
            .manager
            .load_copy_ended_with(load, Some(ask), now.value())
        {
            Ok(loaded) => Ok(loaded),
            Err(Ended::Refused(refused)) => Err(refused),
            Err(Ended::Crashed) => Err(LoadRefused::Stopping),
        }
    }

    /// [`ZonesHandle::checked`] for the refresh task. Under the lock, before anything is written,
    /// the check asks `ask.ask` whether the try holds, then sets its deadline from the bounds in
    /// force, the EDNS EXPIRE of the answer and the deadline that the copy held. The lock also reads
    /// `now`, so a copy that ran out while the check waited for it counts as expired.
    ///
    /// # Errors
    ///
    /// As [`ZonesHandle::checked`], and [`CheckRefused::Refused`] with [`LoadRefused::Late`] or
    /// [`LoadRefused::Left`] where the try no longer holds, with [`LoadRefused::Off`] where the
    /// zone is turned off in the revision in force, or with [`LoadRefused::Changed`] where the
    /// `zonemd` of the try is not the one in force.
    ///
    /// The answer holds the copy that the book holds after the check, whose cell is the one that
    /// the zone answers by.
    pub fn checked_asked(
        self,
        id: &ZoneId,
        ask: &CheckAsk,
        now: impl FnOnce() -> UnixSeconds,
    ) -> Result<Committed<CheckDone>, CheckRefused> {
        let (serial, at, from, expire) = (ask.serial, ask.at, ask.from, ask.ask.expire);
        let asked = Some((&ask.ask, ask.zonemd));
        self.checked_by(id, serial, from, asked, now, |held, secondary| {
            let timers = CopyTimers::of(held.copy.zone().soa(), secondary.bounds());
            let expires = timers.after_check(at, expire, held.deadline.at());
            Checked::new(serial, at, expires, from)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod key_tests;
