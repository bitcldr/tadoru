//! The checks every setting shares, in one place.
//!
//! One function per kind of check, so every message reads the same way. A range
//! message written at each call site is how "between 1 and 100" and "must be
//! 1..100" end up in one file.

use std::fmt::Display;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use crate::error::ConfigError;

/// A number inside its range, or an error naming the setting and both ends.
///
/// The range arrives as its two ends rather than a `RangeInclusive`, so the
/// caller can hold it in one `const`. That const is what the check reads, what
/// the message prints, and what the test compares with the words in the default
/// file, which makes the range one statement instead of three.
pub fn in_range<T>(
    file: &Path,
    setting: &str,
    value: T,
    range: (T, T),
    unit: &str,
) -> Result<T, ConfigError>
where
    T: PartialOrd + Display + Copy,
{
    let (low, high) = range;
    if value >= low && value <= high {
        return Ok(value);
    }
    Err(ConfigError::invalid(
        file,
        setting,
        format!("{value}{unit} is outside {low} to {high}{unit}"),
    ))
}

/// A number at or above its floor, where there is no sensible ceiling.
///
/// `in_range` would need a largest value to state, and inventing one puts a
/// number in the message that no rule stands behind.
pub fn at_least<T>(
    file: &Path,
    setting: &str,
    value: T,
    floor: T,
    unit: &str,
) -> Result<T, ConfigError>
where
    T: PartialOrd + Display + Copy,
{
    if value >= floor {
        return Ok(value);
    }
    Err(ConfigError::invalid(
        file,
        setting,
        format!("{value}{unit} is below {floor}{unit}"),
    ))
}

/// One value must not be larger than another, and the message says which.
pub fn not_larger_than<T>(
    file: &Path,
    setting: &str,
    value: T,
    limit: T,
    limit_setting: &str,
    unit: &str,
) -> Result<(), ConfigError>
where
    T: PartialOrd + Display,
{
    if value <= limit {
        return Ok(());
    }
    Err(ConfigError::invalid(
        file,
        setting,
        format!("{value}{unit} is more than {limit_setting}, which is {limit}{unit}"),
    ))
}

/// An address, with the port written after it or left to default.
///
/// A bare address is tried first. An IPv6 address is full of colons, so looking
/// for a colon to decide whether a port is present reads `2001:db8::1` as an
/// address with a port on it and refuses the whole entry.
///
/// A name is refused rather than looked up. A name needs a resolver to become an
/// address, and this is the file that configures the resolver.
pub fn address(
    file: &Path,
    setting: &str,
    text: &str,
    default_port: u16,
) -> Result<SocketAddr, ConfigError> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    text.parse::<SocketAddr>().map_err(|_| {
        ConfigError::invalid(
            file,
            setting,
            format!(
                "{text:?} is not an address. Write an IP address, with a port after \
                 it or left out to use {default_port}. A name is not accepted, \
                 because resolving one needs the resolver this file configures"
            ),
        )
    })
}

/// Refuse a wildcard address for listening.
///
/// Answering from an address the query did not arrive on makes a client discard
/// the reply, and a machine with more than one address does exactly that. The
/// fix is to name each address, which also makes the log say what is served.
pub fn not_a_wildcard(file: &Path, setting: &str, address: SocketAddr) -> Result<(), ConfigError> {
    let wildcard = match address.ip() {
        IpAddr::V4(ip) => ip.is_unspecified(),
        IpAddr::V6(ip) => ip.is_unspecified(),
    };
    if !wildcard {
        return Ok(());
    }
    Err(ConfigError::invalid(
        file,
        setting,
        format!(
            "{address} listens on every address. Answering from an address the \
             query did not arrive on makes a client discard the reply. Name each \
             address instead"
        ),
    ))
}

/// Refuse port zero, which asks the operating system to choose.
///
/// A chosen port is not a served port. Every UDP worker and the TCP listener
/// bind separately, so port zero gives each of them a different port, and none
/// of them the one a client was told. Found by review.
pub fn not_port_zero(file: &Path, setting: &str, address: SocketAddr) -> Result<(), ConfigError> {
    if address.port() != 0 {
        return Ok(());
    }
    Err(ConfigError::invalid(
        file,
        setting,
        format!(
            "{address} asks the operating system to choose a port. Each listener \
             binds separately, so they would get different ports and none of them \
             the port a client was told. Write the port"
        ),
    ))
}

/// A list must hold something.
pub fn not_empty<T>(file: &Path, setting: &str, list: &[T], why: &str) -> Result<(), ConfigError> {
    if !list.is_empty() {
        return Ok(());
    }
    Err(ConfigError::invalid(
        file,
        setting,
        format!("is empty. {why}"),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn file() -> &'static Path {
        Path::new("server.toml")
    }

    #[test]
    fn a_number_inside_its_range_is_returned() {
        assert_eq!(in_range(file(), "max_retries", 2, (0, 10), "").unwrap(), 2);
    }

    /// The message says the value and both ends, because a message that only
    /// says "out of range" sends somebody back to the documentation.
    #[test]
    fn a_number_outside_its_range_names_the_setting_and_both_ends() {
        let error = in_range(file(), "failure_ttl", 900, (1, 300), " seconds")
            .expect_err("900 is past the end");
        let text = error.to_string();
        assert!(text.contains("failure_ttl"), "{text}");
        assert!(text.contains("900"), "{text}");
        assert!(text.contains("300"), "{text}");
    }

    #[test]
    fn both_ends_of_a_range_are_inside_it() {
        assert!(in_range(file(), "s", 1, (1, 300), "").is_ok());
        assert!(in_range(file(), "s", 300, (1, 300), "").is_ok());
        assert!(in_range(file(), "s", 0, (1, 300), "").is_err());
        assert!(in_range(file(), "s", 301, (1, 300), "").is_err());
    }

    #[test]
    fn a_floor_has_no_invented_ceiling() {
        assert!(at_least(file(), "cache_bytes", 32_768_u64, 32_768, " bytes").is_ok());
        let error = at_least(file(), "cache_bytes", 100_u64, 32_768, " bytes")
            .expect_err("100 is below the floor");
        let text = error.to_string();
        assert!(text.contains("32768"), "{text}");
        assert!(
            !text.contains("18446744073709551615"),
            "invented a ceiling: {text}"
        );
    }

    #[test]
    fn an_address_without_a_port_takes_the_default() {
        let parsed = address(file(), "forwarders", "1.1.1.1", 53).unwrap();
        assert_eq!(parsed, "1.1.1.1:53".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn an_address_with_a_port_keeps_it() {
        let parsed = address(file(), "forwarders", "1.1.1.1:5353", 53).unwrap();
        assert_eq!(parsed.port(), 5353);
    }

    /// An IPv6 address is full of colons, so a colon cannot be the test for
    /// whether a port is written.
    #[test]
    fn an_ipv6_address_without_a_port_is_not_read_as_one_with_a_port() {
        let bare = address(file(), "forwarders", "2001:db8::1", 53).unwrap();
        assert_eq!(bare.port(), 53);
        assert!(bare.is_ipv6());

        let with_port = address(file(), "forwarders", "[2001:db8::1]:5353", 53).unwrap();
        assert_eq!(with_port.port(), 5353);
    }

    #[test]
    fn a_name_is_refused_and_the_message_says_why() {
        let error = address(file(), "forwarders", "dns.example.com", 53)
            .expect_err("a name is not an address");
        let text = error.to_string();
        assert!(text.contains("dns.example.com"), "{text}");
        assert!(text.contains("name is not accepted"), "{text}");
    }

    #[test]
    fn a_wildcard_is_refused_in_both_families() {
        for wildcard in ["0.0.0.0:53", "[::]:53"] {
            let parsed: SocketAddr = wildcard.parse().unwrap();
            assert!(
                not_a_wildcard(file(), "listen", parsed).is_err(),
                "{wildcard} was permitted"
            );
        }
        let named: SocketAddr = "127.0.0.1:53".parse().unwrap();
        assert!(not_a_wildcard(file(), "listen", named).is_ok());
    }

    #[test]
    fn one_value_larger_than_another_names_both() {
        let error = not_larger_than(file(), "a", 5000, 3000, "b", " ms").expect_err("5000 > 3000");
        let text = error.to_string();
        assert!(text.contains("b"), "{text}");
        assert!(text.contains("3000"), "{text}");
    }
}
