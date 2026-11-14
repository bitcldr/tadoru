//! The update check: the reader of an answer of the release feed of the project
//! (`11-console-parity/09-update-check.md`, ADR-347 and ADR-357).
//!
//! [`answer`] says what the head of an answer means, and gives each failure its [`Reason`].
//! [`body`] reads the body of a page within its bounds, and the releases in it, with no IO.
//!
//! No task runs the check yet: the request of the pages comes next, task 6 of the feature adds the
//! task that owns its schedule, and task 7 the settings that turn it on.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "task 6 of 09-update-check.md runs the check")
)]

mod answer;
mod body;
