//! The answers that a failure of the applier comes to.

#![allow(clippy::unwrap_used)]

use super::*;

/// A result that is not known is no answer to the client. Every other failure that the applier gives
/// with SERVFAIL is the failed SERVFAIL that it always was, also one that leaves the result open, as
/// for a zone that is not signed. Breaks: the arm of the failures takes a result that is not known.
#[test]
fn a_result_that_is_not_known_is_no_answer() {
    let zone = zone::ZoneId::new("home-arpa").unwrap();
    let id = config::CommandId::new("dns-1").unwrap();
    let reason = || String::from("a reason");
    let given = |failed| answer_of(Err(failed), &zone, &id);
    assert_eq!(
        given(UpdateFailed::NotKnown { reason: reason() }),
        Some(UpdateAnswer::not_known())
    );
    let failed = Some(UpdateAnswer {
        rcode: Rcode::SERVFAIL,
        result: UpdateResult::Failed,
        extended: None,
    });
    let unsigned_as_before = [
        UpdateFailed::Failed { reason: reason() },
        UpdateFailed::Unsettled { reason: reason() },
        UpdateFailed::Command(config::CommandError::Stopping),
        UpdateFailed::Command(config::CommandError::NotSettled {
            command: id.clone(),
        }),
        UpdateFailed::Command(config::CommandError::Unfinished {
            id: id.clone(),
            state: tadoru_core::CommandState::Received,
        }),
    ];
    for open in unsigned_as_before {
        let said = open.to_string();
        assert_eq!(given(open), failed, "{said}");
    }
    assert_eq!(given(UpdateFailed::Abandoned), None);
}

/// Wait until `done`, at most 20 seconds.
pub(super) async fn until(what: &str, done: impl Fn() -> bool) {
    let started = std::time::Instant::now();
    while !done() {
        assert!(started.elapsed().as_secs() < 20, "{what}");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}
