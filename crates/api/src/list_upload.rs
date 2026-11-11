//! The upload of a list file: `PUT /api/blocking/sources/{id}/list`
//! (`11-console-parity/02-allow-and-block-lists.md`, "The upload").
//!
//! The route comes in its own task. This module holds its parts first: [`identity`] names the
//! command by what the request asks for, [`landing`] says how that command stands, [`owner`] says
//! whether the upload may write the list file, [`check`] reads the body as the pass reads a list
//! file, so the route refuses a list that the pass refuses before it spends a revision on it,
//! [`problem`] is the answer of each refusal, [`batch`] builds the change, and [`write`] holds the
//! steps that wait: the text, the tag, the files of the revision, the submit and the record of a
//! refusal.
//!
//! The items are `pub` until the route calls them. With no caller, a `pub(crate)` item is dead
//! code, which the lints refuse.

pub mod batch;
pub mod check;
pub mod identity;
pub mod landing;
pub mod owner;
pub mod problem;
pub mod write;

#[cfg(test)]
#[path = "list_upload/testing.rs"]
pub(crate) mod testing;

#[cfg(test)]
#[path = "list_upload/uploaded_tests.rs"]
mod uploaded_tests;
