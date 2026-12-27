//! The names of local use: no parent of the public tree delegates one with a DS set. They are the
//! names for private use and tests, and the reverse zones of private and link-local addresses.
//!
//! In `core` because the looks at the parents and the guard of signed names ask the same list.

use dns_proto::Name;

const LOCAL_USE: [&str; 28] = [
    "internal.",
    "home.arpa.",
    "test.",
    "local.",
    "10.in-addr.arpa.",
    "16.172.in-addr.arpa.",
    "17.172.in-addr.arpa.",
    "18.172.in-addr.arpa.",
    "19.172.in-addr.arpa.",
    "20.172.in-addr.arpa.",
    "21.172.in-addr.arpa.",
    "22.172.in-addr.arpa.",
    "23.172.in-addr.arpa.",
    "24.172.in-addr.arpa.",
    "25.172.in-addr.arpa.",
    "26.172.in-addr.arpa.",
    "27.172.in-addr.arpa.",
    "28.172.in-addr.arpa.",
    "29.172.in-addr.arpa.",
    "30.172.in-addr.arpa.",
    "31.172.in-addr.arpa.",
    "168.192.in-addr.arpa.",
    "254.169.in-addr.arpa.",
    "d.f.ip6.arpa.",
    "8.e.f.ip6.arpa.",
    "9.e.f.ip6.arpa.",
    "a.e.f.ip6.arpa.",
    "b.e.f.ip6.arpa.",
];

/// Whether `name` is a name of local use, or under one.
#[must_use]
pub fn is_local_use(name: &Name<'_>) -> bool {
    let local = |apex: &&str| Name::from_text(apex).is_some_and(|apex| name.is_subdomain_of(&apex));
    LOCAL_USE.iter().any(local)
}
