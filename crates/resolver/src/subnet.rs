//! Which zones' servers hear part of a client's address (RFC 7871 section 12.1).
//!
//! Never a server of the root, of a top-level domain, or of an effective top-level domain. The
//! depth of a zone does not decide it: `co.uk` and `example.com` both have two labels, and only
//! one of them is somebody's own. So the rule reads the apex of the zone asked, and refuses three
//! cases. See `docs/05-recursive-resolver/08-ecs.md`.

use dns_proto::Name;

/// Multi-label public suffixes this build knows. A short list of the common ones rather than the
/// whole Public Suffix List, which is a data file of thousands of entries with wildcard and
/// exception rules. Taking that on is a decision about a dependency, which the feature file
/// records. An operator adds a suffix this list misses with `ecs_exclude`.
pub const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "ac.jp", "ac.uk", "co.il", "co.in", "co.jp", "co.kr", "co.nz", "co.uk", "co.za", "com.ar",
    "com.au", "com.br", "com.cn", "com.hk", "com.mx", "com.pl", "com.sg", "com.tr", "com.tw",
    "com.ua", "edu.au", "go.jp", "gov.au", "gov.cn", "gov.uk", "ltd.uk", "me.uk", "ne.jp",
    "net.au", "net.br", "net.cn", "net.in", "net.nz", "net.uk", "or.jp", "or.kr", "org.au",
    "org.br", "org.cn", "org.in", "org.nz", "org.uk", "org.za", "plc.uk",
];

/// Whether a server of the zone at `apex` may hear part of a client's address.
///
/// Not the root and not a top-level domain, which is an apex of one label or none. Not a suffix in
/// [`MULTI_LABEL_SUFFIXES`], and not a suffix in `excluded`, which the operator wrote. A suffix
/// covers the names below it only where it is that name: `co.uk` is refused, and
/// `example.co.uk` is somebody's own zone.
pub fn may_carry(apex: &Name<'_>, excluded: &[Name<'static>]) -> bool {
    if apex.label_count() <= 1 {
        return false;
    }
    let text = apex.to_string();
    let bare = text.trim_end_matches('.').to_ascii_lowercase();
    !MULTI_LABEL_SUFFIXES.contains(&bare.as_str()) && !excluded.iter().any(|name| name == apex)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    #[test]
    fn the_root_a_top_level_domain_and_a_public_suffix_never_carry() {
        for apex in [".", "com", "uk", "co.uk", "CO.UK", "com.au"] {
            assert!(!may_carry(&name(apex), &[]), "{apex}");
        }
        for apex in ["example.com", "example.co.uk", "a.b.example.com"] {
            assert!(may_carry(&name(apex), &[]), "{apex}");
        }
    }

    #[test]
    fn a_suffix_the_operator_adds_never_carries() {
        let excluded = [name("example.net")];
        assert!(!may_carry(&name("example.net"), &excluded));
        assert!(may_carry(&name("www.example.net"), &excluded));
    }
}
