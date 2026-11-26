//! The writes of the files of a zone with its journal in one turn: checkpoint, freeze and thaw.

pub(super) mod checkpoint;
pub(super) mod freeze;
pub(super) mod room;
pub(super) mod thaw;
