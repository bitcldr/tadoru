//! The tests of a backup of the tree with a writer at work: a backup at each step of a
//! redaction, a delete of a segment during a backup, and a copy by hand of the tree of a stopped
//! server.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod answers;
mod by_hand;
mod delete;
mod fixture;
mod steps;
