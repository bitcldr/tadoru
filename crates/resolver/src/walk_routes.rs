//! Where the walk of a built binary sends its queries in a test.
//!
//! Every name server listens on port 53, and the walk never asks loopback. So a test that starts
//! the binary names its servers by documentation addresses, and [`VARIABLE`] routes each one to a
//! socket on loopback. A build without debug assertions, or without the feature `test-routes`,
//! which only a dev-dependency turns on, does not hold this module. A build that a person makes by
//! hand with debug assertions on and with all test targets does hold it, in a release profile too.

use std::net::{IpAddr, SocketAddr};

/// The variable that names the routes, such as `192.0.2.1=127.0.0.1:41001`, with a comma between
/// two of them.
const VARIABLE: &str = "TADORU_TEST_WALK_ROUTES";

/// The routes of [`VARIABLE`], and none where it is not set.
///
/// # Panics
///
/// Where its text does not read. A walk with no route asks port 53 of an address outside this
/// machine.
pub(crate) fn of_tests() -> Vec<(IpAddr, SocketAddr)> {
    let Some(text) = std::env::var_os(VARIABLE) else {
        return Vec::new();
    };
    match text
        .to_str()
        .ok_or("it is not UTF-8".to_owned())
        .and_then(parse)
    {
        Ok(routes) => routes,
        Err(problem) => panic!("{VARIABLE}: {problem}"),
    }
}

/// Where `routes` leads `address`. An IPv4 address in its IPv6 form is the same address.
pub(crate) fn of(routes: &[(IpAddr, SocketAddr)], address: IpAddr) -> Option<SocketAddr> {
    let route = |(from, _): &&(IpAddr, SocketAddr)| from.to_canonical() == address.to_canonical();
    routes.iter().find(route).map(|(_, socket)| *socket)
}

/// The routes that `text` names, or what is wrong with it.
fn parse(text: &str) -> Result<Vec<(IpAddr, SocketAddr)>, String> {
    let mut routes: Vec<(IpAddr, SocketAddr)> = Vec::new();
    for entry in text.split(',') {
        let read = entry.split_once('=').and_then(|(address, socket)| {
            let address: IpAddr = address.parse().ok()?;
            Some((address.to_canonical(), socket.parse::<SocketAddr>().ok()?))
        });
        let Some((address, socket)) = read else {
            return Err(format!("{entry:?} is not ADDRESS=SOCKET"));
        };
        if !socket.ip().is_loopback() {
            return Err(format!("{entry:?} does not lead to loopback"));
        }
        if socket.port() == 0 {
            return Err(format!("{entry:?} names no port"));
        }
        if of(&routes, address).is_some() {
            return Err(format!("{entry:?} routes an address again"));
        }
        routes.push((address, socket));
    }
    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each entry is an address and a socket of either family. Break: a reader that stops after the
    /// first entry.
    #[test]
    fn each_entry_is_a_route() {
        let read = parse("192.0.2.1=127.0.0.1:41001,2001:db8::1=[::1]:41002");
        let routes = [
            ([192, 0, 2, 1].into(), ([127, 0, 0, 1], 41_001).into()),
            (
                [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1].into(),
                ([0, 0, 0, 0, 0, 0, 0, 1], 41_002).into(),
            ),
        ];
        assert_eq!(read, Ok(routes.to_vec()));
    }

    /// An IPv4 address and its IPv6 form have one route, in the text and at the lookup. Breaks: a
    /// reader that keeps the form of the text; a lookup that compares the forms.
    #[test]
    fn both_forms_of_an_ipv4_address_have_one_route() {
        let socket = ([127, 0, 0, 1], 41_001).into();
        let (v4, mapped): (IpAddr, IpAddr) = (
            [192, 0, 2, 1].into(),
            [0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201].into(),
        );
        let read = parse("::ffff:192.0.2.1=127.0.0.1:41001");
        assert_eq!(read, Ok(vec![(v4, socket)]));
        for routed in [v4, mapped] {
            for asked in [v4, mapped] {
                assert_eq!(of(&[(routed, socket)], asked), Some(socket), "{asked}");
            }
        }
        assert_eq!(of(&[(v4, socket)], [192, 0, 2, 2].into()), None);
    }

    /// A text that does not read is refused whole, with the entry that is wrong. Breaks: a reader
    /// that skips such an entry; one that takes a socket outside loopback, or port 0; one that
    /// takes an address twice, in one form or in two.
    #[test]
    fn a_text_that_does_not_read_is_refused() {
        for (text, problem) in [
            ("", "\"\" is not ADDRESS=SOCKET"),
            ("192.0.2.1", "\"192.0.2.1\" is not ADDRESS=SOCKET"),
            (
                "192.0.2.1=127.0.0.1",
                "\"192.0.2.1=127.0.0.1\" is not ADDRESS=SOCKET",
            ),
            (
                "ns.example=127.0.0.1:41001",
                "\"ns.example=127.0.0.1:41001\" is not ADDRESS=SOCKET",
            ),
            ("192.0.2.1=127.0.0.1:41001,", "\"\" is not ADDRESS=SOCKET"),
            (
                "192.0.2.1=198.51.100.1:53",
                "\"192.0.2.1=198.51.100.1:53\" does not lead to loopback",
            ),
            (
                "192.0.2.1=127.0.0.1:41001,192.0.2.1=127.0.0.1:41002",
                "\"192.0.2.1=127.0.0.1:41002\" routes an address again",
            ),
            (
                "192.0.2.1=127.0.0.1:41001,::ffff:192.0.2.1=127.0.0.1:41002",
                "\"::ffff:192.0.2.1=127.0.0.1:41002\" routes an address again",
            ),
            (
                "192.0.2.1=127.0.0.1:0",
                "\"192.0.2.1=127.0.0.1:0\" names no port",
            ),
            (
                "2001:db8::1=[::1]:0",
                "\"2001:db8::1=[::1]:0\" names no port",
            ),
        ] {
            assert_eq!(parse(text), Err(problem.to_owned()), "{text:?}");
        }
    }
}
