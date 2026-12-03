//! The settings `rate_stranger_answers_per_minute` and `rate_stranger_answers_per_second`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::super::{FILE, Server};
use crate::raw;

fn read(text: &str) -> Result<Server, crate::ConfigError> {
    let raw: raw::Server = toml::from_str(text).unwrap();
    Server::validate(raw, Path::new(FILE))
}

/// Absent, the bar of a stranger is 60 a minute and the budget of the server is 500 a second, the
/// defaults of `RateLimits`, whatever the bars of a client say. Break: a default of 1000, or a bar
/// that follows `rate_queries_per_minute`.
#[test]
fn the_limits_of_strangers_have_defaults_of_their_own() {
    for text in [
        "",
        "rate_queries_per_minute = 0\nrate_udp_queries_per_minute = 7",
    ] {
        let server = read(text).unwrap();
        assert_eq!(server.rate_stranger_answers_per_minute(), 60, "{text}");
        assert_eq!(server.rate_stranger_answers_per_second(), 500, "{text}");
    }
    assert_eq!(
        tadoru_core::RateLimits::DEFAULT_STRANGER_ANSWERS_PER_MINUTE,
        60
    );
    assert_eq!(
        tadoru_core::RateLimits::DEFAULT_STRANGER_ANSWERS_PER_SECOND,
        500
    );
}

/// Each takes 0 to 1000000, apart from the other, and is written back as it was read. 1000001 is
/// refused with the name of the setting. Breaks: one field behind both; a range of 1 at the bottom;
/// a write-back that drops the value.
#[test]
fn each_takes_0_to_1000000_and_is_written_back() {
    for (minute, second) in [(0, 500), (60, 0), (1_000_000, 1_000_000), (5, 9)] {
        let server = read(&format!(
            "rate_stranger_answers_per_minute = {minute}\nrate_stranger_answers_per_second = \
             {second}"
        ))
        .unwrap();
        assert_eq!(server.rate_stranger_answers_per_minute(), minute);
        assert_eq!(server.rate_stranger_answers_per_second(), second);
        let shape = raw::Server::from(&server);
        assert_eq!(shape.rate_stranger_answers_per_minute, Some(minute));
        assert_eq!(shape.rate_stranger_answers_per_second, Some(second));
    }
    for setting in [
        "rate_stranger_answers_per_minute",
        "rate_stranger_answers_per_second",
    ] {
        let error = read(&format!("{setting} = 1000001")).expect_err("past its range");
        assert_eq!(error.setting.as_deref(), Some(setting));
        assert!(
            error
                .to_string()
                .contains("1000001 is outside 0 to 1000000"),
            "{error}"
        );
    }
}
