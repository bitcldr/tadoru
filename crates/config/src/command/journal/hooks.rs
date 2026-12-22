//! The test hooks of the writers of the journal: the steps of a test and the faults of the writes
//! of an expiry sweep (`sweep`), of the recovery of the changes of records at a start
//! (`recovery`), of the replay of a generation and of a start (`updates`), of a change of records
//! (`submit`) and of the try of a result that a zone owes (`owed`). The module is behind
//! `cfg(test)`, so only a test of this crate holds one. `journal.rs` holds the fallbacks of every
//! other build, which give what the writes do alone: no step, no fault, and no id or zone of a
//! test.

pub(in crate::command) mod owed;
pub(in crate::command) mod recovery;
pub(in crate::command) mod submit;
pub(in crate::command) mod sweep;
pub(in crate::command) mod updates;
