//! The setting `keep_one_row_in`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::super::Server;
use crate::raw;

fn read(text: &str) -> Result<Server, crate::ConfigError> {
    let raw: raw::Server = toml::from_str(text).unwrap();
    Server::validate(raw, Path::new("server.toml"))
}

/// Absent is one in 1, every question a row; 1 and 1,000 are taken; 0 and 1,001 are refused with
/// the name of the setting. Break: take the range of `retention_days`, and 1,001 is taken.
#[test]
fn keep_one_row_in_takes_1_to_1000() {
    assert_eq!(read("").unwrap().keep_one_row_in(), 1);
    assert_eq!(read("keep_one_row_in = 1").unwrap().keep_one_row_in(), 1);
    assert_eq!(
        read("keep_one_row_in = 1000").unwrap().keep_one_row_in(),
        1000
    );
    for refused in ["keep_one_row_in = 0", "keep_one_row_in = 1001"] {
        let error = read(refused).unwrap_err().to_string();
        assert!(error.contains("keep_one_row_in"), "{refused}: {error}");
    }
}
