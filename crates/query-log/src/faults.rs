//! The faults inside a failed read of the log or of the stats, by their names. A [`crate::Fault`]
//! holds one, and no public function gives one: each holds the path of a file and the words or the
//! code of what failed, and never a value of a row. They are named here so that a type that can
//! reach them has a name outside the crate.

pub use crate::durable::{DurableError, Step, Untrusted};
pub use crate::frame::{Fault, Refusal, Unwritable};
pub use crate::index::CacheFull;
pub use crate::retention::NoRoom;
pub use crate::rollup::MonthError;
pub use crate::segment::{HeadWaits, SegmentError};
