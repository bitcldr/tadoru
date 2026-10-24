//! What the tests of the recovery of the changes of records build: commands, chains and files.

use tadoru_core::CommandId;

pub(super) const ZONE: &str = "a-test";

pub(super) fn command() -> CommandId {
    CommandId::new(format!("records:{}:{}", "1".repeat(32), "2".repeat(32))).unwrap()
}
