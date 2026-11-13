//! The upload of a list file: `PUT /api/blocking/sources/{id}/list`
//! (`11-console-parity/02-allow-and-block-lists.md`, "The upload").
//!
//! [`route`] is the handler, and runs the parts in the order of "The work": [`identity`] names the
//! command by what the request asks for, [`landing`] says how that command stands, [`owner`] says
//! whether the upload may write the list file, [`check`] reads the body as the pass reads a list
//! file, so the route refuses a list that the pass refuses before it spends a revision on it,
//! [`problem`] is the answer of each refusal, [`batch`] builds the change, and [`write`] holds the
//! steps that wait: the text, the tag, the files of the revision, the submit and the record of a
//! refusal.
//!
//! The parts are `pub`, as they were before the route came. Task 19 adds the accept to them.

pub mod batch;
pub mod check;
pub mod delete;
pub mod identity;
pub mod landing;
pub mod owner;
pub mod problem;
pub mod read;
pub mod route;
pub mod write;

#[cfg(test)]
#[path = "list_upload/testing.rs"]
pub(crate) mod testing;

#[cfg(test)]
#[path = "list_upload/uploaded_tests.rs"]
mod uploaded_tests;
