//! Which names go to a resolver the operator chose, rather than out to the internet.

use crate::Forwarder;

use std::collections::HashMap;

use dns_proto::{LowercaseName, LowercaseSuffix, Name};

/// What a forward says about the DNSSEC chain of its suffix, and why.
///
/// A forwarded private zone is unsigned data from a zone that does not exist in the public tree.
/// A validating resolver that treats it as bogus answers SERVFAIL for every name in it, so an
/// operator who forwards a local zone says so here.
///
/// A setting rather than a rule about every forward. Treating every forwarded suffix as insecure
/// would turn validation off for a public signed suffix that somebody forwards for another reason.
///
/// The note lives on [`Dnssec::Insecure`] rather than beside it. A note says why validation is off,
/// so a note on a forward that validates explains nothing, and a shape that cannot hold one cannot
/// be written by mistake. Review found the note as a field of its own, where `config` was
/// the only thing keeping the pair honest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Dnssec {
    /// Validate this suffix the way every other name is validated.
    #[default]
    Validate,
    /// Do not validate it, because the operator says the chain to the root is absent or broken.
    Insecure {
        /// The operator's own words about why, for whoever reads the file. `None` where they wrote
        /// none.
        note: Option<String>,
    },
}

impl Dnssec {
    /// The word an operator writes, with no note on it, or `None` for a word this build does not
    /// know.
    ///
    /// The note arrives separately, because it is a key of its own in the file. [`Dnssec::with_note`]
    /// puts the two together, and it is the only way a note reaches this type.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "validate" => Some(Self::Validate),
            "insecure" => Some(Self::Insecure { note: None }),
            _ => None,
        }
    }

    /// The same value carrying this note, or `None` where this value validates.
    ///
    /// `None` is the refusal a caller turns into a message. `config` is that caller, and it names
    /// the file, the entry and the key, which is why the answer here is not an error type.
    #[must_use]
    pub fn with_note(self, note: String) -> Option<Self> {
        match self {
            Self::Validate => None,
            Self::Insecure { .. } => Some(Self::Insecure { note: Some(note) }),
        }
    }

    /// The word this reads back as, which is the word a file writes.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Validate => "validate",
            Self::Insecure { .. } => "insecure",
        }
    }

    /// The note, or `None` where this value validates or carries none.
    #[must_use]
    pub fn note(&self) -> Option<&str> {
        match self {
            Self::Validate => None,
            Self::Insecure { note } => note.as_deref(),
        }
    }

    /// Every word an operator can write, for a refusal that offers the choices.
    pub const WORDS: [&str; 2] = ["validate", "insecure"];
}

/// One suffix, and where the names inside it go.
///
/// A query whose name is inside the suffix goes to the destinations in `to` and nowhere else, each
/// a [`Forwarder`] of the forms that `forwarders` takes. The
/// answer comes back as it is, cached like any other answer, and carries the AA bit clear,
/// because this server is not authoritative for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    suffix: Name<'static>,
    first: Forwarder,
    rest: Vec<Forwarder>,
    dnssec: Dnssec,
    rebind_protection: bool,
}

impl Forward {
    /// The names under this suffix go to these destinations.
    ///
    /// The first destination is its own argument, so an entry with none cannot be built. A forward
    /// with nowhere to send a query is not a forward, and a `Vec` a caller has to keep non-empty is
    /// an invariant written in a comment. Review asked for this twice.
    ///
    /// The note, where there is one, is inside `dnssec`. `config` bounds its length and refuses a
    /// control character in it, because the text reaches a log line.
    ///
    /// `rebind_protection` is whether an answer from this destination is held to the rebinding
    /// check. An operator gets `true`, and a forward to a router on this network is what `false` is
    /// for.
    #[must_use]
    pub fn new(
        suffix: Name<'static>,
        first: Forwarder,
        rest: Vec<Forwarder>,
        dnssec: Dnssec,
        rebind_protection: bool,
    ) -> Self {
        Self {
            suffix,
            first,
            rest,
            dnssec,
            rebind_protection,
        }
    }

    /// The suffix, which is the name this forward is about and every name under it.
    #[must_use]
    pub fn suffix(&self) -> &Name<'static> {
        &self.suffix
    }

    /// Where to send a query for a name inside the suffix, in the order of the file. Never empty.
    pub fn to(&self) -> impl Iterator<Item = &Forwarder> {
        std::iter::once(&self.first).chain(&self.rest)
    }

    /// The first destination, for a caller that wants one without the others.
    #[must_use]
    pub fn first(&self) -> &Forwarder {
        &self.first
    }

    /// Whether an answer from this destination is held to the rebinding check.
    ///
    /// `true` by default, so a forward is as guarded as the ordinary upstream list. A forward to a
    /// resolver on this network answers private addresses for the names it handed out, which is
    /// what the check refuses, so that case sets it `false`.
    #[must_use]
    pub fn rebind_protection(&self) -> bool {
        self.rebind_protection
    }

    /// Whether this suffix is validated, and the note where it is not.
    #[must_use]
    pub fn dnssec(&self) -> &Dnssec {
        &self.dnssec
    }

    /// What the operator wrote about this suffix.
    ///
    /// It is shown where the forward is shown: in the file, on the API and in the log line of a
    /// load. No client receives it. An `insecure` forward is never a negative trust anchor, and a
    /// broken public name goes in `[[negative_trust_anchor]]`, which has a note of its own.
    #[must_use]
    pub fn note(&self) -> Option<&str> {
        self.dnssec.note()
    }
}

/// What a stub zone says about the answers of its route:
/// whether they are held to the rebinding check, and whether they are validated.
///
/// In `core` beside [`Forward`], whose two settings these are, because `config` reads them from the
/// `zone.toml` of the stub and `pipeline` acts on them, and neither crate can depend on the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubRule {
    apex: Name<'static>,
    dnssec: Dnssec,
    rebind_protection: bool,
}

impl StubRule {
    /// The rule of the stub at `apex`.
    #[must_use]
    pub fn new(apex: Name<'static>, dnssec: Dnssec, rebind_protection: bool) -> Self {
        Self {
            apex,
            dnssec,
            rebind_protection,
        }
    }

    /// The apex of the stub.
    #[must_use]
    pub fn apex(&self) -> &Name<'static> {
        &self.apex
    }

    /// Whether the answers under the stub are validated, and the note where they are not.
    #[must_use]
    pub fn dnssec(&self) -> &Dnssec {
        &self.dnssec
    }

    /// Whether an answer under the stub is held to the rebinding check. `true` by default, as for
    /// a [`Forward`], and `false` for a private domain whose servers answer private addresses.
    #[must_use]
    pub fn rebind_protection(&self) -> bool {
        self.rebind_protection
    }
}

/// The forwards of one revision, in the order the file wrote them.
///
/// In `core` for the reason [`crate::Recursion`] is: `config` checks what an operator wrote,
/// `pipeline` asks which suffix a name is in, and neither crate can depend on the other.
///
/// The type is `Forwards` rather than `Forwarders`, because `forwarders` in `server.toml` already
/// names the ordinary upstream list. One name per thing, and the word an operator writes for one
/// of these is `[[forward]]`.
///
/// Nothing here refuses an entry. `config` is the checker, the same as it is for
/// [`crate::Recursion`] and [`crate::Rebinding`], because a refusal has to name the file, the
/// entry and the key, and none of those are things this crate knows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Forwards {
    /// The entries, in the order of the file.
    entries: Vec<Forward>,
    /// The suffix of each entry, as its wire bytes in lower case, to its place in `entries`. Where
    /// two entries share a suffix, which `config` refuses, the first place stays.
    by_suffix: HashMap<Vec<u8>, usize>,
    /// One bit for each wire length that a suffix of an entry has, so a walk of the suffixes of a
    /// name probes the map only at a length that can match. A server with a few forwards then pays
    /// a probe at one or two suffixes of a name, where every suffix of it is a probe otherwise.
    lengths: [u128; 2],
}

impl Forwards {
    /// Take the entries of one revision, in the order they were written.
    #[must_use]
    pub fn of(entries: Vec<Forward>) -> Self {
        let mut by_suffix = HashMap::with_capacity(entries.len());
        let mut lengths = [0u128; 2];
        for (at, forward) in entries.iter().enumerate() {
            let key = forward.suffix.wire().to_ascii_lowercase();
            set_length(&mut lengths, key.len());
            by_suffix.entry(key).or_insert(at);
        }
        Self {
            entries,
            by_suffix,
            lengths,
        }
    }

    /// The forward for this name, and its place in the file, or `None` for the ordinary upstream
    /// list.
    ///
    /// The longest matching suffix wins, so a forward for `1.168.192.in-addr.arpa` and one for
    /// `in-addr.arpa` can both exist and the specific one decides. The same walk
    /// `zone::Zones::covering` does, and for the same reason: the suffixes of the name in lower
    /// case, longest first, each one probe of [`Forwards::at_suffix`].
    ///
    /// The set keeps the order of the file, which is the only thing a refusal about an entry can
    /// name. Review found a sort by suffix length moving an entry away from its place.
    ///
    /// The place comes back with the entry, because `pipeline` builds one client per entry and
    /// finds it by the same number.
    #[must_use]
    pub fn for_name(&self, name: &Name<'_>) -> Option<(usize, &Forward)> {
        if self.by_suffix.is_empty() {
            return None;
        }
        LowercaseName::of(name)
            .suffixes()
            .find_map(|suffix| self.at_suffix(suffix))
    }

    /// The forward whose suffix is exactly `suffix`, and its place in the file, or `None`.
    ///
    /// The map is read only where a suffix of an entry has the length of `suffix`, so a name with
    /// no forward near it costs a bit test for each of its suffixes. Where two entries share a
    /// suffix, which `config` refuses, this gives the first.
    #[must_use]
    pub fn at_suffix(&self, suffix: LowercaseSuffix<'_>) -> Option<(usize, &Forward)> {
        let bytes = suffix.bytes();
        if !has_length(&self.lengths, bytes.len()) {
            return None;
        }
        let at = *self.by_suffix.get(bytes)?;
        self.entries.get(at).map(|forward| (at, forward))
    }

    /// The entries, in the order the file wrote them.
    pub fn iter(&self) -> core::slice::Iter<'_, Forward> {
        self.entries.iter()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Mark `length` in the bits of `Forwards::lengths`. A wire length is 1 to 255.
fn set_length(lengths: &mut [u128; 2], length: usize) {
    if let Some(word) = lengths.get_mut(length / 128) {
        *word |= 1 << (length % 128);
    }
}

/// Whether `length` is marked in the bits of `Forwards::lengths`.
fn has_length(lengths: &[u128; 2], length: usize) -> bool {
    lengths
        .get(length / 128)
        .is_some_and(|word| word & (1 << (length % 128)) != 0)
}

/// Which route a proof of a denial came by, so the spans it leaves answer only names that go the
/// same way.
///
/// A span answers names nobody asked about. Take a `[[forward]]` for `corp.example.com` to a
/// server inside the network. The public `example.com` can deny that name, and its span must not
/// answer it. So `cache` keeps the spans of each route apart, and `pipeline` names the route. A
/// stub is a route of its own too: a span that the public root proves for `local.` must not answer
/// NXDOMAIN for `_ldap._tcp.dc._msdcs.corp.local` under a stub of an Active Directory domain.
///
/// The store of the spans owns its route (`Via<'static>`). A route names itself for one query by
/// borrowing its name, so a read copies nothing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Via<'a> {
    /// The ordinary upstream list, or the recursive walk.
    Upstream,
    /// A `[[forward]]` entry, named by its suffix, at the trust epoch of its route. A forward that
    /// does not validate stays at 0. A span proven at an older epoch, under a chain store the
    /// forward no longer reads, answers nothing.
    Forward(Name<'a>, u64),
    /// The walk of a stub zone, named by its apex, at the trust epoch of its route. Apart from a
    /// forward at the same name, because the two are two routes. A span proven at an older epoch,
    /// under a chain store the stub no longer reads, answers nothing.
    Stub(Name<'a>, u64),
}

impl Via<'_> {
    /// The same route, owning its name, as the store of the spans keeps it.
    pub fn into_owned(self) -> Via<'static> {
        match self {
            Self::Upstream => Via::Upstream,
            Self::Forward(suffix, epoch) => Via::Forward(suffix.into_owned(), epoch),
            Self::Stub(apex, epoch) => Via::Stub(apex.into_owned(), epoch),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap_or_else(|| panic!("{text} is a name"))
    }

    fn to(text: &str) -> Forwarder {
        Forwarder::Plain(
            text.parse()
                .unwrap_or_else(|_| panic!("{text} is an address")),
        )
    }

    fn forward(suffix: &str, destination: &str) -> Forward {
        Forward::new(
            name(suffix),
            to(destination),
            Vec::new(),
            Dnssec::default(),
            true,
        )
    }

    /// A forward gives its destinations in the order of the file, the first one first.
    #[test]
    fn a_forward_keeps_its_destinations_in_order() {
        let forward = Forward::new(
            name("home.lan"),
            to("192.168.1.1:53"),
            vec![to("192.168.1.2:53"), to("192.168.1.3:5353")],
            Dnssec::default(),
            true,
        );
        assert_eq!(forward.first(), &to("192.168.1.1:53"));
        let all: Vec<String> = forward.to().map(ToString::to_string).collect();
        assert_eq!(
            all,
            ["192.168.1.1:53", "192.168.1.2:53", "192.168.1.3:5353"]
        );
    }

    /// A name inside a suffix finds it, and a name outside every suffix finds nothing.
    #[test]
    fn a_name_inside_a_suffix_finds_its_forward() {
        let forwards = Forwards::of(vec![forward("home.lan", "192.168.1.1:53")]);
        for inside in ["home.lan", "tablet.home.lan", "a.b.home.lan"] {
            let (at, found) = forwards
                .for_name(&name(inside))
                .unwrap_or_else(|| panic!("{inside} is inside home.lan"));
            assert_eq!(at, 0, "the only entry, and the first one");
            assert_eq!(found.suffix(), &name("home.lan"));
        }
        for outside in ["example.com", "lan", "home.lan.example.com", "."] {
            assert!(
                forwards.for_name(&name(outside)).is_none(),
                "{outside} is outside home.lan"
            );
        }
    }

    /// The longest matching suffix wins, whichever order the file wrote the two entries in.
    ///
    /// Both orders, because a walk that took the first match would pass one of them. The set keeps
    /// the file order, so the lookup is the only thing that can get this right.
    #[test]
    fn the_longest_suffix_wins() {
        let specific = forward("1.168.192.in-addr.arpa", "192.168.1.1:53");
        let general = forward("in-addr.arpa", "10.0.0.1:53");
        for entries in [
            vec![specific.clone(), general.clone()],
            vec![general, specific],
        ] {
            let forwards = Forwards::of(entries.clone());
            // The set is the file, in order. Nothing here sorts.
            assert_eq!(
                forwards.iter().map(Forward::suffix).collect::<Vec<_>>(),
                entries.iter().map(Forward::suffix).collect::<Vec<_>>()
            );
            let (at, found) = forwards
                .for_name(&name("42.1.168.192.in-addr.arpa"))
                .expect("a reverse name inside both suffixes");
            assert_eq!(found.suffix(), &name("1.168.192.in-addr.arpa"));
            // The place is the place in the file, which is what the client is found by.
            assert_eq!(
                forwards.iter().nth(at).map(Forward::suffix),
                Some(found.suffix()),
                "the place names the entry it came with"
            );
            // A name inside the general suffix alone still finds it.
            let (_, found) = forwards
                .for_name(&name("42.2.168.192.in-addr.arpa"))
                .expect("a reverse name inside the general suffix");
            assert_eq!(found.suffix(), &name("in-addr.arpa"));
        }
    }

    /// xorshift64 of a fixed seed, so each run reads the same sets and names.
    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// The labels that the random suffixes and names are made of, so that they meet often.
    const LABELS: [&str; 6] = ["lan", "home", "iot", "a", "corp", "x"];

    /// A name of one to four random labels, each letter in a random case.
    fn drawn(state: &mut u64) -> Name<'static> {
        let count = 1 + next(state) % 4;
        let text: Vec<String> = (0..count)
            .map(|_| {
                let label = LABELS[(next(state) % 6) as usize];
                label
                    .chars()
                    .map(|letter| match next(state) % 2 {
                        0 => letter.to_ascii_uppercase(),
                        _ => letter,
                    })
                    .collect()
            })
            .collect();
        name(&text.join("."))
    }

    /// The forward of a name by a scan of every entry: each suffix that holds the name, by
    /// `is_subdomain_of`, which ignores case, and the longest of them.
    fn scanned<'f>(forwards: &'f Forwards, asked: &Name<'_>) -> Option<&'f Forward> {
        forwards
            .iter()
            .filter(|forward| asked.is_subdomain_of(forward.suffix()))
            .max_by_key(|forward| forward.suffix().label_count())
    }

    /// The walk of the suffixes of a name over the index finds what a scan of every entry finds,
    /// over random sets with no two entries at one suffix and random names in a random case.
    #[test]
    fn the_walk_finds_what_a_scan_of_every_entry_finds() {
        let mut state = 0x9e37_79b9_7f4a_7c15;
        let mut found = 0;
        for _ in 0..300 {
            let mut entries: Vec<Forward> = Vec::new();
            for _ in 0..next(&mut state) % 6 {
                let suffix = drawn(&mut state);
                if entries.iter().all(|held| held.suffix() != &suffix) {
                    entries.push(Forward::new(
                        suffix,
                        to("192.0.2.1:53"),
                        Vec::new(),
                        Dnssec::default(),
                        true,
                    ));
                }
            }
            let forwards = Forwards::of(entries);
            for _ in 0..20 {
                let asked = drawn(&mut state);
                let walked = forwards.for_name(&asked);
                assert_eq!(
                    walked.map(|(_, forward)| forward.suffix()),
                    scanned(&forwards, &asked).map(Forward::suffix),
                    "{asked} in {:?}",
                    forwards.iter().map(Forward::suffix).collect::<Vec<_>>()
                );
                if let Some((at, forward)) = walked {
                    assert_eq!(
                        forwards.iter().nth(at),
                        Some(forward),
                        "the place of {asked}"
                    );
                    found += 1;
                }
            }
        }
        // Many names meet a forward and many meet none, so the loop holds both ends.
        assert!(
            found > 300 && found < 5000,
            "{found} of 6000 names forwarded"
        );
    }

    /// Where two entries share a suffix, which `config` refuses, the first one is the forward, in
    /// either case of the second.
    #[test]
    fn of_two_entries_at_one_suffix_the_first_is_the_forward() {
        let forwards = Forwards::of(vec![
            forward("home.lan", "192.168.1.1:53"),
            forward("HOME.lan", "192.168.1.2:53"),
        ]);
        let (at, found) = forwards.for_name(&name("tv.home.lan")).expect("a forward");
        assert_eq!(at, 0);
        assert_eq!(found.first(), &to("192.168.1.1:53"));
    }

    /// A name of `length` wire bytes, of labels of 63 letters and shorter ones, or the root.
    fn of_length(length: usize) -> Name<'static> {
        let mut labels = Vec::new();
        let mut left = length - 1;
        while left > 0 {
            // A label takes its letters and a length byte. A rest of one byte holds no label, so
            // the label before it gives one up.
            let mut taken = left.min(64);
            if left - taken == 1 {
                taken -= 1;
            }
            labels.push("q".repeat(taken - 1));
            left -= taken;
        }
        let text = match labels.is_empty() {
            true => ".".to_owned(),
            false => labels.join("."),
        };
        let made = name(&text);
        assert_eq!(made.wire_len(), length, "{text}");
        made
    }

    /// A forward of each wire length a name can have (1, then 3 to 255) is found at its own name,
    /// and below it where a label fits in front. So the bit of every length is read where it is set.
    #[test]
    fn a_forward_of_each_length_is_found() {
        for length in std::iter::once(1).chain(3..=255) {
            let suffix = of_length(length);
            let forwards = Forwards::of(vec![Forward::new(
                suffix.clone(),
                to("192.0.2.1:53"),
                Vec::new(),
                Dnssec::default(),
                true,
            )]);
            let at_own = forwards.for_name(&suffix).map(|(_, found)| found.suffix());
            assert_eq!(at_own, Some(&suffix), "length {length}");
            if length <= 253 {
                let below = match suffix.is_root() {
                    true => name("z"),
                    false => name(&format!("z.{suffix}")),
                };
                let found = forwards.for_name(&below).map(|(_, found)| found.suffix());
                assert_eq!(found, Some(&suffix), "below length {length}");
            }
        }
    }

    /// No entries means every name goes to the ordinary upstream list.
    #[test]
    fn an_empty_set_forwards_nothing() {
        let forwards = Forwards::default();
        assert!(forwards.is_empty());
        assert!(forwards.for_name(&name("home.lan")).is_none());
    }

    /// Both words read, and each reads back as it is written.
    #[test]
    fn every_dnssec_word_round_trips() {
        for word in Dnssec::WORDS {
            let policy = Dnssec::parse(word).unwrap_or_else(|| panic!("{word} is a word"));
            assert_eq!(policy.as_str(), word);
            assert_eq!(policy.note(), None, "a parsed word carries no note");
        }
        assert_eq!(Dnssec::parse("off"), None);
        assert_eq!(Dnssec::default(), Dnssec::Validate);
    }

    /// A note goes on `insecure` and nowhere else.
    ///
    /// The shape is the rule: a note says why validation is off, so a forward that validates has no
    /// place to keep one. `config` turns the `None` here into a message naming the entry.
    #[test]
    fn a_note_goes_only_on_an_insecure_forward() {
        let insecure = Dnssec::parse("insecure").expect("a word");
        let carried = insecure
            .with_note(String::from("the vendor's chain is broken"))
            .expect("insecure takes a note");
        assert_eq!(carried.note(), Some("the vendor's chain is broken"));
        assert_eq!(carried.as_str(), "insecure", "the word does not move");

        assert_eq!(
            Dnssec::Validate.with_note(String::from("why")),
            None,
            "a forward that validates has nothing for a note to explain"
        );
    }

    /// A stub rule says what it was built with, and an insecure one keeps its note.
    #[test]
    fn a_stub_rule_holds_its_settings() {
        let rule = StubRule::new(name("corp.example"), Dnssec::Validate, false);
        assert_eq!(rule.apex(), &name("corp.example"));
        assert_eq!(rule.dnssec(), &Dnssec::Validate);
        assert!(!rule.rebind_protection());
        let insecure = Dnssec::Insecure { note: None }
            .with_note(String::from("no chain"))
            .expect("a note");
        let rule = StubRule::new(name("corp.example"), insecure, true);
        assert_eq!(rule.dnssec().note(), Some("no chain"));
        assert!(rule.rebind_protection());
    }
}
