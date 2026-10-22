//! Helpers that the tests of more than one module of this crate share.

use dns_proto::Name;

use crate::{Zone, ZoneId};

/// A generator of numbers for the property tests of the fold and of a record change, seeded so
/// that a failure runs again the same.
pub(crate) struct Draw(pub(crate) u64);

impl Draw {
    pub(crate) fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).unwrap() % bound.max(1)
    }

    /// One line of a zone at home.arpa: a record at one of a few owners, served or turned off.
    pub(crate) fn line(&mut self) -> String {
        let (owner, last) = (self.below(12), self.below(250));
        match self.below(5) {
            0 => format!("h{owner} IN A 192.0.2.{last}"),
            1 => format!("g{owner} 60 IN A 192.0.2.{last}"),
            2 => format!("h{owner} IN TXT \"t{last}\""),
            3 => format!("h{owner} IN AAAA 2001:db8::{last:x}"),
            _ => format!(";off h{owner} IN A 198.51.100.{last}"),
        }
    }
}

/// A zone at home.arpa of up to 200 drawn lines past its SOA, its NS and the address of `ns`,
/// and its text.
pub(crate) fn drawn_zone(draw: &mut Draw) -> (Zone, String) {
    let mut lines = std::collections::BTreeSet::new();
    for _ in 0..draw.below(201) {
        lines.insert(draw.line());
    }
    let text = lines.into_iter().fold(
        String::from(
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
        ),
        |text, line| text + &line + "\n",
    );
    let zone = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &text,
    )
    .unwrap();
    (zone, text)
}
