//! One entry of a DNS listen list: an address and port, and the device that it is bound to.
//!
//! `11-console-parity/06-transport-settings.md`, "A listener on a device" (decision 316). The six
//! DNS listen lists of `node.toml` hold this type: `listen`, `tls_listen`, `https_listen`,
//! `http_listen`, `quic_listen` and `http3_listen`. An entry is written as an address, a port
//! after it or left to the default of its list, and `@` with the name of a device after that,
//! such as `192.0.2.1:53@eth0`.
//!
//! The type holds the form of an entry. The rules of a listener, such as no wildcard address and
//! no port zero, are checks of `config`, which reads the lists.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// The name of a network device, or of a VRF, that a listener is bound to.
///
/// 1 to 15 bytes, the limit of the kernel (`IFNAMSIZ` holds 16 with the closing NUL), with no
/// `/`, no `:`, no `@`, no white space and no control character, and not `.` or `..`. White space
/// and control characters are those of Unicode, so a no-break space or an em space past ASCII is
/// refused too (review LD-A-007). The kernel
/// refuses the same names in `dev_valid_name`, but for `@`, which an entry splits at, and for the
/// control characters, which a log line must not carry. Its test of a space also takes the byte
/// 0xA0, so a character whose UTF-8 holds that byte, such as `à`, is refused too: no device has
/// such a name. Any other character takes the kernel's rule, so `eth0.100` and a name past ASCII
/// read. [`Device::new`] is the one way to make one, so a name that [`ListenEntry`] writes always
/// reads back.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Device(String);

impl Device {
    /// The longest name of a device, in bytes.
    pub const MAX_LEN: usize = 15;

    /// The device named `name`, or why the name cannot be one.
    pub fn new(name: &str) -> Result<Self, ListenEntryProblem> {
        if name.is_empty() {
            return Err(ListenEntryProblem::EmptyDevice);
        }
        if name.len() > Self::MAX_LEN {
            return Err(ListenEntryProblem::LongDevice {
                name: name.to_owned(),
            });
        }
        if matches!(name, "." | "..") {
            return Err(ListenEntryProblem::DotDevice {
                name: name.to_owned(),
            });
        }
        if let Some(character) = name.chars().find(|c| {
            matches!(c, '/' | ':' | '@') || c.is_whitespace() || c.is_control() || holds_a0(*c)
        }) {
            return Err(ListenEntryProblem::DeviceCharacter {
                name: name.to_owned(),
                character,
            });
        }
        Ok(Self(name.to_owned()))
    }

    /// The name, as it was written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether the UTF-8 of `character` holds the byte 0xA0, which the kernel reads as a space in a
/// name of a device.
fn holds_a0(character: char) -> bool {
    let mut bytes = [0; 4];
    character
        .encode_utf8(&mut bytes)
        .bytes()
        .any(|byte| byte == 0xA0)
}

impl fmt::Display for Device {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

/// Why [`ListenEntry::parse`] or [`Device::new`] refused a text.
///
/// A detail error, the same as `AccessProblem`: the caller names the file and the setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListenEntryProblem {
    /// The part before `@`, or the whole text where it has no `@`, is not an IP address with a
    /// port after it or left out.
    #[error("is not an address")]
    NotAnAddress,
    /// `@` with no name after it.
    #[error("names no device after @. Write the name of a device after @, or remove the @")]
    EmptyDevice,
    /// A name longer than [`Device::MAX_LEN`].
    #[error(
        "names the device {name:?}, which is {} bytes. The name of a device is 15 bytes at most",
        .name.len()
    )]
    LongDevice {
        /// The name, as written.
        name: String,
    },
    /// A name that holds a character that no name of a device holds here.
    #[error(
        "names the device {name:?}, which holds {character:?}. The name of a device holds no /, \
         no :, no @, no white space, no control character, and no character whose UTF-8 holds \
         the byte 0xA0"
    )]
    DeviceCharacter {
        /// The name, as written.
        name: String,
        /// The first character of the name that is refused.
        character: char,
    },
    /// The name `.` or `..`, which the kernel gives no device.
    #[error("names the device {name:?}, and no device is named . or ..")]
    DotDevice {
        /// The name, as written.
        name: String,
    },
}

/// One of the six DNS listen lists of `node.toml`, whose entries are [`ListenEntry`].
///
/// A served listener of DNS is keyed by its list and its address (decision 317), because one
/// address and port can be in a TCP list and a UDP list at once, such as `tls_listen` and
/// `quic_listen`. `Serving` and `config` share this key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ListenList {
    /// `listen`: plain DNS over UDP and TCP.
    Listen,
    /// `tls_listen`: DNS over TLS.
    TlsListen,
    /// `https_listen`: DNS over HTTPS.
    HttpsListen,
    /// `http_listen`: plain HTTP from a reverse proxy.
    HttpListen,
    /// `quic_listen`: DNS over QUIC.
    QuicListen,
    /// `http3_listen`: DNS over HTTPS on HTTP/3.
    Http3Listen,
}

impl ListenList {
    /// The six lists, in the order of the rules of `node.toml`.
    pub const ALL: [Self; 6] = [
        Self::Listen,
        Self::TlsListen,
        Self::HttpsListen,
        Self::HttpListen,
        Self::QuicListen,
        Self::Http3Listen,
    ];

    /// The name of the list in `node.toml`.
    #[must_use]
    pub fn setting(self) -> &'static str {
        match self {
            Self::Listen => "listen",
            Self::TlsListen => "tls_listen",
            Self::HttpsListen => "https_listen",
            Self::HttpListen => "http_listen",
            Self::QuicListen => "quic_listen",
            Self::Http3Listen => "http3_listen",
        }
    }
}

/// One entry of a DNS listen list: the address and port to listen on, and the device that the
/// socket is bound to, or none.
///
/// [`ListenEntry::parse`] reads the form of `node.toml`, and `Display` writes it back, so the
/// writer of a generation keeps the device of each entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListenEntry {
    address: SocketAddr,
    device: Option<Device>,
}

impl ListenEntry {
    /// The entry of `address`, bound to `device` where it names one.
    ///
    /// `Display` writes no flow information of an IPv6 address, as `SocketAddr` writes none, so an
    /// entry reads back the same only where its flow information is zero. Every entry that
    /// [`ListenEntry::parse`] gives has zero.
    #[must_use]
    pub fn new(address: SocketAddr, device: Option<Device>) -> Self {
        Self { address, device }
    }

    /// Read one entry. The text before the first `@`, or the whole text where it holds none, is
    /// an IP address, which takes `default_port`, or an address with a port after it, such as
    /// `192.0.2.1:53` or `[2001:db8::1]:53`. The text after the `@` is the name of a device.
    ///
    /// An address never holds `@`, so the first one splits the entry, and a second one falls in
    /// the name, which refuses it. A name of a host is not an address, and white space around the
    /// entry is refused, as before this type.
    pub fn parse(text: &str, default_port: u16) -> Result<Self, ListenEntryProblem> {
        let (written, name) = match text.split_once('@') {
            Some((written, name)) => (written, Some(name)),
            None => (text, None),
        };
        let address = match written.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, default_port),
            Err(_) => written
                .parse::<SocketAddr>()
                .map_err(|_| ListenEntryProblem::NotAnAddress)?,
        };
        let device = name.map(Device::new).transpose()?;
        Ok(Self { address, device })
    }

    /// The address and port to listen on.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The device that the socket is bound to, or `None` for none.
    #[must_use]
    pub fn device(&self) -> Option<&Device> {
        self.device.as_ref()
    }
}

impl From<SocketAddr> for ListenEntry {
    /// The entry of `address` with no device.
    fn from(address: SocketAddr) -> Self {
        Self::new(address, None)
    }
}

impl fmt::Display for ListenEntry {
    /// The address with its port, as `SocketAddr` writes it, and `@` with the device after it
    /// where the entry names one. [`ListenEntry::parse`] reads it back.
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.device {
            None => write!(out, "{}", self.address),
            Some(device) => write!(out, "{}@{device}", self.address),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn entry(address: &str, device: Option<&str>) -> ListenEntry {
        ListenEntry::new(
            address.parse().unwrap(),
            device.map(|name| Device::new(name).unwrap()),
        )
    }

    /// Every form that the lists read before this type reads to the same address, and each entry
    /// writes the text that is written here by hand.
    #[test]
    fn each_form_of_an_address_reads_and_writes_back() {
        for (text, address, written) in [
            ("192.0.2.1", "192.0.2.1:53", "192.0.2.1:53"),
            ("192.0.2.1:5300", "192.0.2.1:5300", "192.0.2.1:5300"),
            ("2001:db8::1", "[2001:db8::1]:53", "[2001:db8::1]:53"),
            (
                "[2001:db8::1]:853",
                "[2001:db8::1]:853",
                "[2001:db8::1]:853",
            ),
            ("[fe80::1%7]:53", "[fe80::1%7]:53", "[fe80::1%7]:53"),
            ("[fe80::1%0]:53", "[fe80::1]:53", "[fe80::1]:53"),
        ] {
            let read = ListenEntry::parse(text, 53).unwrap();
            assert_eq!(read, entry(address, None), "{text}");
            assert_eq!(read.to_string(), written, "{text}");
        }
    }

    /// A device after `@` is read with its address, and written back after it.
    #[test]
    fn a_device_reads_and_writes_back_after_its_address() {
        for (text, address, device, written) in [
            (
                "192.0.2.1@eth0",
                "192.0.2.1:53",
                "eth0",
                "192.0.2.1:53@eth0",
            ),
            ("10.8.0.1:53@wg0", "10.8.0.1:53", "wg0", "10.8.0.1:53@wg0"),
            (
                "[2001:db8::1]:853@vrf-blue",
                "[2001:db8::1]:853",
                "vrf-blue",
                "[2001:db8::1]:853@vrf-blue",
            ),
            (
                "2001:db8::1@lo",
                "[2001:db8::1]:53",
                "lo",
                "[2001:db8::1]:53@lo",
            ),
            (
                "192.0.2.1@abcdefghijklmno",
                "192.0.2.1:53",
                "abcdefghijklmno",
                "192.0.2.1:53@abcdefghijklmno",
            ),
        ] {
            let read = ListenEntry::parse(text, 53).unwrap();
            assert_eq!(read, entry(address, Some(device)), "{text}");
            assert_eq!(read.device().map(Device::as_str), Some(device), "{text}");
            assert_eq!(read.to_string(), written, "{text}");
        }
    }

    /// What the lists refused before this type stays refused as no address: a name of a host, a
    /// named or bare scope, white space, brackets with no port.
    #[test]
    fn what_is_not_an_address_stays_refused() {
        for text in [
            "",
            "dns.example",
            "dns.example:53",
            "fe80::1%7",
            "[fe80::1%eth0]:53",
            "[fe80::1%7]",
            "[2001:db8::1]",
            " 192.0.2.1",
            "192.0.2.1 ",
            "192.0.2.1 :53",
            "@eth0",
            "192.0.2.1:53 @eth0",
            "192.0.2.1:99999@eth0",
            "dns.example@eth0",
        ] {
            assert_eq!(
                ListenEntry::parse(text, 53),
                Err(ListenEntryProblem::NotAnAddress),
                "{text:?}"
            );
        }
    }

    /// A name of a device that the rule refuses gives its own problem, after the address reads.
    #[test]
    fn a_name_that_is_no_device_is_refused() {
        let long = "abcdefghijklmnop";
        assert_eq!(
            ListenEntry::parse("192.0.2.1:53@", 53),
            Err(ListenEntryProblem::EmptyDevice)
        );
        assert_eq!(
            ListenEntry::parse(&format!("192.0.2.1:53@{long}"), 53),
            Err(ListenEntryProblem::LongDevice { name: long.into() })
        );
        for (name, character) in [
            ("a/b", '/'),
            ("eth0@x", '@'),
            ("eth 0", ' '),
            ("eth0 ", ' '),
            ("a\tb", '\t'),
            ("a\u{7}b", '\u{7}'),
            ("a\nb", '\n'),
            ("a\u{a0}b", '\u{a0}'),
            ("eth0:1", ':'),
            (":", ':'),
            ("à", 'à'),
            ("aĠb", 'Ġ'),
            ("ࠠ", 'ࠠ'),
        ] {
            assert_eq!(
                ListenEntry::parse(&format!("192.0.2.1:53@{name}"), 53),
                Err(ListenEntryProblem::DeviceCharacter {
                    name: name.into(),
                    character
                }),
                "{name:?}"
            );
        }
        for name in [".", ".."] {
            assert_eq!(
                Device::new(name),
                Err(ListenEntryProblem::DotDevice { name: name.into() })
            );
        }
        // The kernel refuses only the names `.` and `..`, and a dot elsewhere: a VLAN, a name of
        // dots alone past two, and names past ASCII whose UTF-8 holds no byte 0xA0.
        for name in [
            "eth0.100", "a..b", "...", ".a", "vrf-blue", "ñ", "日本", "é水", "Ā",
        ] {
            assert_eq!(Device::new(name).unwrap().as_str(), name, "{name:?}");
        }
        // A name of two bytes past the limit in characters of more than one byte is long too:
        // the limit counts bytes.
        assert_eq!(
            Device::new("ééééééééé"),
            Err(ListenEntryProblem::LongDevice {
                name: "ééééééééé".into()
            })
        );
        assert_eq!(Device::new("éééééée").unwrap().as_str(), "éééééée");
    }

    /// A message of a refused name quotes the name and the character, so a control character
    /// shows escaped and never reaches a log line or an answer as it is.
    #[test]
    fn a_refused_name_is_quoted_in_its_message() {
        let problem = Device::new("a\nb").unwrap_err();
        assert_eq!(
            problem.to_string(),
            "names the device \"a\\nb\", which holds '\\n'. The name of a device holds no /, \
             no :, no @, no white space, no control character, and no character whose UTF-8 \
             holds the byte 0xA0"
        );
        let problem = Device::new("..").unwrap_err();
        assert_eq!(
            problem.to_string(),
            "names the device \"..\", and no device is named . or .."
        );
        let problem = Device::new("abcdefghijklmnop").unwrap_err();
        assert_eq!(
            problem.to_string(),
            "names the device \"abcdefghijklmnop\", which is 16 bytes. The name of a device is \
             15 bytes at most"
        );
    }

    /// A generator of the property tests, xorshift, so each seed gives one run.
    struct Draws(u64);

    impl Draws {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from(self.0 >> 33).unwrap() % bound
        }

        fn bits(&mut self) -> u128 {
            (0..8).fold(0, |all, _| (all << 16) | self.below(1 << 16) as u128)
        }
    }

    /// Characters that a name of a device can hold, with some of more than one byte. A dot is
    /// one of them, and a name of the property that comes out as `.` or `..` takes one more.
    const NAME: &[char] = &['a', 'z', 'A', '0', '9', '-', '_', '.', 'é', '水'];

    /// Property: an entry of a random address, IPv4 or IPv6 with a scope or none, a random port
    /// and a random device or none, reads back from what it writes as the same entry, whatever
    /// the default port. The flow information of each address is zero, as in every parsed one.
    #[test]
    fn an_entry_reads_back_from_what_it_writes() {
        let mut draws = Draws(0x5eed_1157_e9c0_ffee);
        for _ in 0..20_000 {
            let port = draws.below(1 << 16) as u16;
            let address = match draws.below(2) {
                0 => SocketAddr::from((std::net::Ipv4Addr::from(draws.bits() as u32), port)),
                _ => SocketAddr::V6(std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::from(draws.bits()),
                    port,
                    0,
                    match draws.below(3) {
                        0 => 0,
                        _ => draws.bits() as u32,
                    },
                )),
            };
            let device = match draws.below(3) {
                0 => None,
                _ => {
                    let mut name = String::new();
                    let wanted = 1 + draws.below(Device::MAX_LEN);
                    while name.len() < wanted {
                        let next = NAME[draws.below(NAME.len())];
                        if name.len() + next.len_utf8() > Device::MAX_LEN {
                            break;
                        }
                        name.push(next);
                    }
                    if matches!(name.as_str(), "." | "..") {
                        name.push('a');
                    }
                    Some(Device::new(&name).unwrap())
                }
            };
            let written = ListenEntry::new(address, device);
            let default_port = draws.below(1 << 16) as u16;
            assert_eq!(
                ListenEntry::parse(&written.to_string(), default_port),
                Ok(written.clone()),
                "{written}"
            );
        }
    }

    /// The rule of the kernel, `dev_valid_name` of `net/core/dev.c`, over the bytes of a name:
    /// 1 to 15 bytes, not `.` or `..`, and no `/`, no `:` and no byte that its `isspace` takes,
    /// which are the six spaces of ASCII and 0xA0. Written apart from [`Device::new`], for the
    /// property below.
    fn kernel_takes(name: &str) -> bool {
        let bytes = name.as_bytes();
        (1..=15).contains(&bytes.len())
            && !matches!(name, "." | "..")
            && !bytes
                .iter()
                .any(|byte| matches!(byte, b'/' | b':' | b' ' | b'\t'..=b'\r' | 0xA0))
    }

    /// Property: over random names of an alphabet that holds each edge of the rule, a device
    /// reads exactly where the kernel takes the name and the name holds no `@` and no control or
    /// white space character, which this server refuses beside the kernel. Break: take `:`.
    #[test]
    fn a_device_reads_where_the_kernel_takes_its_name() {
        const EDGES: &[char] = &[
            'a', '0', '-', '.', '/', ':', '@', ' ', '\t', '\u{b}', '\u{7}', '\u{7f}', '\u{85}',
            '\u{a0}', 'é', 'à', 'Ġ', '水', '\u{2003}',
        ];
        let mut draws = Draws(0xdec0_de15_a0a0_0001);
        let (mut taken, mut refused) = (0, 0);
        for _ in 0..50_000 {
            let name: String = (0..draws.below(18))
                .map(|_| EDGES[draws.below(EDGES.len())])
                .collect();
            let ours = !name
                .chars()
                .any(|c| c == '@' || c.is_control() || c.is_whitespace());
            let wanted = kernel_takes(&name) && ours;
            assert_eq!(Device::new(&name).is_ok(), wanted, "{name:?}");
            if wanted {
                taken += 1;
            } else {
                refused += 1;
            }
        }
        assert!(
            taken > 1_000 && refused > 1_000,
            "{taken} taken, {refused} refused"
        );
    }

    /// The six lists, in order, each with its name.
    #[test]
    fn each_list_has_its_name() {
        let names: Vec<&str> = ListenList::ALL.iter().map(|list| list.setting()).collect();
        assert_eq!(
            names,
            [
                "listen",
                "tls_listen",
                "https_listen",
                "http_listen",
                "quic_listen",
                "http3_listen"
            ]
        );
    }

    /// Property: on texts one edit away from a written entry, an inserted, deleted or replaced
    /// character, the reader never panics, and an entry that it reads writes a text that reads to
    /// it again. The reads reach each shape of an entry: IPv4, bracketed IPv6 with a port, an
    /// IPv6 scope, and a device. Break: refuse every address with a port.
    #[test]
    fn a_text_that_reads_writes_back_to_itself() {
        const WRITTEN: &[&str] = &[
            "192.0.2.1:53",
            "192.0.2.1",
            "10.8.0.1:853@wg0",
            "127.0.0.1:65535@eth0",
            "2001:db8::1@lo",
            "[2001:db8::1]:853",
            "[::1]:53",
            "[fe80::1%7]:5353@vrf-blue",
            "[fe80::12%42]:53",
        ];
        const ALPHABET: &[char] = &[
            '0', '1', '2', '5', '9', 'a', 'f', 'e', '.', ':', '[', ']', '%', '@', '/', ' ', '\t',
            '\u{7}', 'é', 'x',
        ];
        let mut draws = Draws(0x0dd_ba11_cafe_f00d);
        let (mut four, mut bracketed, mut scoped, mut device) = (0, 0, 0, 0);
        for _ in 0..200_000 {
            let mut text: Vec<char> = WRITTEN[draws.below(WRITTEN.len())].chars().collect();
            let at = draws.below(text.len() + 1);
            let character = ALPHABET[draws.below(ALPHABET.len())];
            match draws.below(3) {
                0 => text.insert(at, character),
                1 if at < text.len() => {
                    text.remove(at);
                }
                _ if at < text.len() => text[at] = character,
                _ => text.push(character),
            }
            let text: String = text.into_iter().collect();
            let Ok(entry) = ListenEntry::parse(&text, 53) else {
                continue;
            };
            assert_eq!(
                ListenEntry::parse(&entry.to_string(), 53),
                Ok(entry.clone()),
                "{text:?}"
            );
            match entry.address() {
                SocketAddr::V4(_) => four += 1,
                SocketAddr::V6(six) if six.scope_id() != 0 => scoped += 1,
                SocketAddr::V6(_) => {}
            }
            bracketed += usize::from(text.starts_with('['));
            device += usize::from(entry.device().is_some());
        }
        for (shape, count) in [
            ("IPv4", four),
            ("bracketed with a port", bracketed),
            ("scoped", scoped),
            ("with a device", device),
        ] {
            assert!(count > 0, "no edited text read as an entry {shape}");
        }
    }
}
