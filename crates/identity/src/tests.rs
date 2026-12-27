//! The readers and the checks. Each refusal starts from an input that is good up to the one thing
//! under test, and names its reason.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod ask;
mod claims;
mod fixtures;
mod flow;
mod keys;
mod metadata;
mod reasons;
mod redemption;
mod seeds;
mod token;
