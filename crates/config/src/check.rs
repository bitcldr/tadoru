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

/// Refuse an IPv4 address written as an IPv6 address.
///
/// `::ffff:192.168.1.5` is how IPv6 writes the IPv4 address `192.168.1.5`. A socket bound to it
/// serves IPv4 traffic and reports every client in the same mapped form. An access list of IPv4
/// ranges holds none of those clients, because a range of one family holds no client of the other,
/// so a listener spelled this way refuses the whole network it was meant to serve. Two spellings of
/// one address are also two names for one listener in the log.
///
/// Review found this through the refusal it caused. The choice is to refuse the spelling here
/// rather than to unmap each client, which would leave the recursion list, the bypass list and the
/// client table answering the same address differently.
pub fn not_mapped_ipv4(file: &Path, setting: &str, address: SocketAddr) -> Result<(), ConfigError> {
    let IpAddr::V6(ip) = address.ip() else {
        return Ok(());
    };
    let Some(ipv4) = ip.to_ipv4_mapped() else {
        return Ok(());
    };
    Err(ConfigError::invalid(
        file,
        setting,
        format!(
            "{address} is the IPv4 address {ipv4} written as an IPv6 address. A \
             socket bound to it reports every client in the same form, and \
             `allow_recursion` then holds none of them. Write {ipv4} instead"
        ),
    ))
}

/// Refuse a wildcard address for listening.
///
/// Answering from an address the query did not arrive on makes a client discard
/// the reply, and a machine with more than one address does exactly that. The
/// fix is to name each address, which also makes the log say what is served.
pub fn not_a_wildcard(file: &Path, setting: &str, address: SocketAddr) -> Result<(), ConfigError> {
    if !is_wildcard(address) {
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

/// Whether this address is every address rather than one.
///
/// `::ffff:0.0.0.0` is the IPv4 wildcard written as an IPv6 address, and a socket bound to it
/// takes every IPv4 address the way `0.0.0.0` does. `Ipv6Addr::is_unspecified` answers no to it,
/// because it is not `::`. So the mapped form is asked separately, or one spelling of the wildcard
/// walks through a rule written for it. Found by review.
fn is_wildcard(address: SocketAddr) -> bool {
    match address.ip() {
        IpAddr::V4(ip) => ip.is_unspecified(),
        IpAddr::V6(ip) => {
            ip.is_unspecified() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_unspecified())
        }
    }
}

/// One address this server sends queries to.
///
/// [`address`] plus the two refusals a destination needs and a listener does not. A wildcard is
/// not somewhere to send: as a destination `0.0.0.0` means this machine, so a list naming it is a
/// server asking itself, which is the loop `no_forward_points_here` exists to refuse. Port zero is
/// nowhere at all, and it fails on every send rather than when somebody wrote the file.
///
/// Review found `forwarders` going through neither this nor the loop check, while a
/// `[[forward]]` destination went through the loop check alone.
pub fn destination(
    file: &Path,
    setting: &str,
    text: &str,
    default_port: u16,
) -> Result<SocketAddr, ConfigError> {
    let address = self::address(file, setting, text, default_port)?;
    if is_wildcard(address) {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "{address} is every address rather than one. As a destination it means this \
                 machine, so a query sent there comes back here and waits for itself. Name the \
                 resolver to ask"
            ),
        ));
    }
    if address.port() == 0 {
        return Err(ConfigError::invalid(
            file,
            setting,
            format!(
                "{address} asks for port zero, which nothing listens on. Write the port the \
                 resolver holds, or leave the port out to use {default_port}"
            ),
        ));
    }
    Ok(address)
}

/// Refuse an IPv4 address or range written as an IPv6 one, in a rule about a client.
///
/// `::ffff:192.168.1.0/120` is how IPv6 spells `192.168.1.0/24`. A client of that network arrives
/// as an IPv4 address, and a rule of one family holds no address of the other
/// (`dns_proto::IpNet::contains`), so the entry reads like a rule and matches nothing at all. A
/// silent nothing in an access list or in `bypass` is worse than a refusal at the file.
///
/// A listener refuses the same spelling for a related reason ([`not_mapped_ipv4`]), and
/// `rebind_inside` refuses the whole space it reaches with a message of its own. Review found
/// `bypass` taking it, and every list of client rules goes through this now, a range through
/// [`not_a_mapped_range`].
pub fn not_a_mapped_client(
    file: &Path,
    setting: &str,
    written: &str,
    address: IpAddr,
) -> Result<(), ConfigError> {
    // Both spellings: `::ffff:192.168.1.10` is the mapped form, and `::192.168.1.10` the
    // deprecated compatible one. `::` and `::1` mean themselves, and `::1` is in the default
    // `allow_recursion`. The rule is `dns-proto`'s, which the client address of a proxy reads too.
    // Review found the compatible form walking past the first version of this.
    if !dns_proto::ip_net::embeds_ipv4_address(address) {
        return Ok(());
    }
    Err(ConfigError::invalid(
        file,
        setting,
        format!(
            "{written} writes an IPv4 address as an IPv6 one. A client of it arrives as an IPv4 \
             address, and a rule of one family holds no address of the other, so this matches \
             nothing. Write the entry in the IPv4 form, with its own prefix where it has one"
        ),
    ))
}

/// Refuse an IPv4 range written as an IPv6 one, as [`not_a_mapped_client`] refuses an address.
///
/// `::/96` is the IPv4 space in the compatible form, and `::0.0.0.0/96` writes it. Its address is
/// `::`, which [`not_a_mapped_client`] lets through, because `::` means itself. So `::/96` and
/// each range inside it are refused whatever the address, unless the range holds nothing but `::`
/// and `::1`: `::/127`, `::` and `::1`. Review of the update policy found `::0.0.0.0/96` taken
/// there and in every list of client rules, and then `::/127` refused. Every list of client rules
/// that takes a range calls this, and a reader of one address calls [`not_a_mapped_client`].
pub fn not_a_mapped_range(
    file: &Path,
    setting: &str,
    written: &str,
    net: dns_proto::IpNet,
) -> Result<(), ConfigError> {
    not_a_mapped_client(file, setting, written, net.address())?;
    match net.address() {
        IpAddr::V6(six) if (96..127).contains(&net.prefix()) && six.segments()[..6] == [0; 6] => {
            Err(ConfigError::invalid(
                file,
                setting,
                format!(
                    "{written} is ::/96 or a range inside it, which writes IPv4 addresses in IPv6 form. \
                     A client of one arrives as an IPv4 address, so the range matches no IPv4 \
                     client. Write each IPv4 range in the IPv4 form"
                ),
            ))
        }
        _ => Ok(()),
    }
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

/// The first address of `fe80::/10`, which is where link-local space starts.
///
/// A subnet that holds this address holds the whole range, because every prefix
/// wider than `/10` that contains it contains all of it.
pub(crate) const LINK_LOCAL: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0);

/// Refuse a link-local IPv6 address, whichever selector or rule names it.
///
/// It is ambiguous without a zone: `fe80::1` is a different machine on every link,
/// and this server compares the address a socket reported without one. So a policy
/// about it is a policy nobody can read.
///
/// IPv4 has no equivalent to refuse. `169.254.0.0/16` is link-local as well, and it
/// carries no zone anywhere, so an address in it names one machine the same way any
/// other IPv4 address does.
pub(crate) fn refuse_a_link_local(
    address: IpAddr,
    written: &str,
    file: &Path,
    setting: &str,
) -> Result<(), ConfigError> {
    let IpAddr::V6(six) = address else {
        return Ok(());
    };
    if six.segments()[0] & 0xffc0 != 0xfe80 {
        return Ok(());
    }
    Err(ConfigError::invalid(
        file,
        setting,
        format!(
            "{written} is a link-local address, which names a different machine on every link. \
             Name an address this server keeps"
        ),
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

    /// Every spelling of the wildcard is refused, and a named address is not.
    ///
    /// `::ffff:0.0.0.0` is the third spelling, and it is the one review found walking through.
    /// It binds every IPv4 address, so a revision holding it is the open listener the rule
    /// exists to stop (`04-blocking-and-first-deploy/11-first-deploy-safety.md`).
    #[test]
    fn a_wildcard_is_refused_in_every_spelling() {
        for wildcard in [
            "0.0.0.0:53",
            "[::]:53",
            "[::ffff:0.0.0.0]:53",
            "[::ffff:0:0]:53",
        ] {
            let parsed: SocketAddr = wildcard.parse().unwrap();
            assert!(
                not_a_wildcard(file(), "listen", parsed).is_err(),
                "{wildcard} was permitted"
            );
        }
        for named in ["127.0.0.1:53", "[::1]:53", "[::ffff:127.0.0.1]:53"] {
            let parsed: SocketAddr = named.parse().unwrap();
            assert!(
                not_a_wildcard(file(), "listen", parsed).is_ok(),
                "{named} was refused"
            );
        }
    }

    /// An IPv4 address written as an IPv6 address is refused, and the message names both forms.
    ///
    /// A socket bound to `::ffff:192.168.1.5` reports every client in the mapped form, and
    /// `allow_recursion` holds none of them, so the listener refuses the network it was meant to
    /// serve. Review found that refusal, and this is where the spelling stops.
    #[test]
    fn an_ipv4_address_written_as_ipv6_is_refused() {
        let parsed: SocketAddr = "[::ffff:192.168.1.5]:53".parse().unwrap();
        let error = not_mapped_ipv4(file(), "listen", parsed).expect_err("the mapped form");
        let text = error.to_string();
        assert!(text.contains("192.168.1.5"), "{text}");
        for plain in ["192.168.1.5:53", "[::1]:53", "[2001:db8::1]:53"] {
            let parsed: SocketAddr = plain.parse().unwrap();
            assert!(
                not_mapped_ipv4(file(), "listen", parsed).is_ok(),
                "{plain} was refused"
            );
        }
    }

    #[test]
    fn one_value_larger_than_another_names_both() {
        let error = not_larger_than(file(), "a", 5000, 3000, "b", " ms").expect_err("5000 > 3000");
        let text = error.to_string();
        assert!(text.contains("b"), "{text}");
        assert!(text.contains("3000"), "{text}");
    }
}
