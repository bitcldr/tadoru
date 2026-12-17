//! The public forwarders: the table of services that the console offers in "Add a public
//! forwarder".
//!
//! The table is built into the server, beside [`super::BLOCKLISTS`], and a release changes it.
//! Nothing here asks a resolver or fetches a page. One operator can run several services with
//! different filters and policies, so an entry is a service profile, not an operator.
//!
//! A test holds the rules that a test can hold: each list of entries is a `forwarders` that
//! [`crate::Server::validate`] takes, and each entry is of the transport that it is listed under.
//! An encrypted transport holds one entry, and no entry stands in two places. The ids are unique,
//! each page is `https`, `as_of` is a real date that is not ahead, no text names a rival product,
//! and the table keeps its bounds: [`MAX_PROFILES`], [`ForwarderProfile::MAX_TRANSPORTS`],
//! [`TransportEntries::MAX_ENTRIES`] and [`ForwarderProfile::MAX_TEXT`]. A test cannot prove what a
//! service filters, whether it validates DNSSEC or whether it sends a client subnet. So the comment
//! above each profile records the evidence, and the review of a change to the table reads it.

use tadoru_core::Transport;
use tadoru_core::Transport::{Http3, Https, Tls, Udp};

/// The most profiles the table may hold. The console shows them all in one picker.
pub const MAX_PROFILES: usize = 60;

// The bound holds in the build too, so a table past it does not compile.
const _: () = assert!(FORWARDERS.len() <= MAX_PROFILES);

/// What a service refuses to answer, in one word.
///
/// A closed set: the console has a word for each, and a word for a value it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    /// Malware, phishing and the hosts that control malware.
    Malware,
    /// Sites for adults.
    Adult,
    /// Ads and tracking.
    Ads,
}

impl Filter {
    /// The word that the route gives for this filter: `malware`, `adult` or `ads`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Malware => "malware",
            Self::Adult => "adult",
            Self::Ads => "ads",
        }
    }
}

/// What the operator's own pages say about one property of a service.
///
/// `Unknown` is a value of its own. Where the pages do not say, or say two things, the profile
/// says `Unknown`, not `No`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stated {
    /// The pages say that the service does it.
    Yes,
    /// The pages say that the service does not do it.
    No,
    /// The pages do not say, or do not agree.
    Unknown,
}

impl Stated {
    /// The word that the route gives: `yes`, `no` or `unknown`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Unknown => "unknown",
        }
    }
}

/// The entries of `forwarders` that reach a service over one transport.
///
/// A plain service lists one entry for each address. An encrypted one lists one entry, with its
/// addresses in the parentheses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportEntries {
    transport: Transport,
    entries: &'static [&'static str],
}

impl TransportEntries {
    /// The most entries that one transport of a profile may list.
    pub const MAX_ENTRIES: usize = 4;

    /// The transport of each entry. A plain entry, which asks over UDP and over TCP for an answer
    /// cut short, is [`Transport::Udp`].
    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// The entries, each as an entry of `forwarders` is written.
    pub fn entries(&self) -> &'static [&'static str] {
        self.entries
    }
}

/// One public service that the console can propose for `forwarders`, or for the `to` of a
/// `[[forward]]`.
///
/// The fields are private and [`FORWARDERS`] is the only value, so each profile that a caller
/// reads is one that the test of this module held to its rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwarderProfile {
    id: &'static str,
    operator: &'static str,
    service: &'static str,
    filters: &'static [Filter],
    dnssec: Stated,
    ecs: Stated,
    entries: &'static [TransportEntries],
    privacy: &'static str,
    homepage: &'static str,
    as_of: &'static str,
}

impl ForwarderProfile {
    /// The most transports that one profile may offer.
    pub const MAX_TRANSPORTS: usize = 6;

    /// The most bytes of each text: the id, the operator, the service, the two pages, `as_of` and
    /// each entry.
    pub const MAX_TEXT: usize = 200;

    /// The name of the profile, unique in the table, such as `quad9-secure`.
    pub fn id(&self) -> &'static str {
        self.id
    }

    /// Who runs the service.
    pub fn operator(&self) -> &'static str {
        self.operator
    }

    /// The name of the service, from its operator's page: the label of the service, after the
    /// heading of the product where the page puts the label under one, as in `1.1.1.1 for
    /// Families, Block malware`.
    pub fn service(&self) -> &'static str {
        self.service
    }

    /// What it refuses to answer, each filter once. Empty is none of the three.
    pub fn filters(&self) -> &'static [Filter] {
        self.filters
    }

    /// Whether it validates DNSSEC.
    pub fn dnssec(&self) -> Stated {
        self.dnssec
    }

    /// Whether it sends EDNS Client Subnet onward.
    pub fn ecs(&self) -> Stated {
        self.ecs
    }

    /// The entries of each transport that it offers, each transport once.
    pub fn entries(&self) -> &'static [TransportEntries] {
        self.entries
    }

    /// The page of its privacy policy, `https`.
    pub fn privacy(&self) -> &'static str {
        self.privacy
    }

    /// The page of the service, `https`.
    pub fn homepage(&self) -> &'static str {
        self.homepage
    }

    /// The date of the read of the pages, `YYYY-MM-DD`.
    pub fn as_of(&self) -> &'static str {
        self.as_of
    }
}

/// The entries of one transport, short enough for one line of the table.
const fn over(transport: Transport, entries: &'static [&'static str]) -> TransportEntries {
    TransportEntries { transport, entries }
}

/// The public forwarders, in the order that the console shows them.
///
/// Each profile has its evidence in the comment above it: the page of each value and the date of
/// the read, which is `as_of`. The review of a change to the table reads those pages. The table
/// keeps one entry of a transport on one line, past the width that `rustfmt` keeps, so that a
/// reader can hold each entry against the page it comes from.
#[rustfmt::skip]
pub const FORWARDERS: &[ForwarderProfile] = &[
    // Evidence, read on 2026-12-17, every page again that day (first read on 2026-11-15, and the
    // pages said the same):
    // - The addresses, and "no content filtering":
    //   https://developers.cloudflare.com/1.1.1.1/ip-addresses/. DoT on them by the name
    //   one.one.one.one: https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-tls/. DoH at
    //   https://one.one.one.one/dns-query, which the example of the page shows:
    //   https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/.
    // - dnssec, "a DNSSEC-validating resolver", and ecs, "It does not send the EDNS Client Subnet
    //   (ECS) header": https://developers.cloudflare.com/1.1.1.1/faq/. The page of the privacy
    //   policy, "1.1.1.1 Public DNS Resolver", is `privacy`.
    // - The transport h3, "DoH supports the HTTP, HTTP/2, and HTTP/3 protocols":
    //   https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/. Its endpoint is the
    //   DoH one above, and the page of API requests says "use HTTP/2 or HTTP/3, which supports
    //   multiplexing multiple requests over a single connection". Its addresses are those of the
    //   first bullet.
    // - one.one.one.one resolves to the four addresses, and the certificate on 1.1.1.1 holds the
    //   name.
    ForwarderProfile {
        id: "cloudflare",
        operator: "Cloudflare",
        service: "1.1.1.1",
        filters: &[],
        dnssec: Stated::Yes,
        ecs: Stated::No,
        entries: &[
            over(Udp, &["1.1.1.1:53", "1.0.0.1:53", "[2606:4700:4700::1111]:53", "[2606:4700:4700::1001]:53"]),
            over(Tls, &["tls://one.one.one.one (1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001)"]),
            over(Https, &["https://one.one.one.one/dns-query (1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001)"]),
            over(Http3, &["h3://one.one.one.one/dns-query (1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001)"]),
        ],
        privacy: "https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/",
        homepage: "https://developers.cloudflare.com/1.1.1.1/",
        as_of: "2026-12-17",
    },
    // Evidence, read on 2026-11-15:
    // - The addresses, under "Block malware":
    //   https://developers.cloudflare.com/1.1.1.1/ip-addresses/. The names of DoT and DoH, and the
    //   filters, "malware, phishing, or (optionally) adult content":
    //   https://developers.cloudflare.com/1.1.1.1/setup/#1111-for-families. It keeps the policy of
    //   1.1.1.1. dnssec and ecs are unknown: the FAQ speaks of 1.1.1.1 alone.
    // - security.cloudflare-dns.com resolves to the four addresses, and their certificate holds the
    //   name.
    ForwarderProfile {
        id: "cloudflare-security",
        operator: "Cloudflare",
        service: "1.1.1.1 for Families, Block malware",
        filters: &[Filter::Malware],
        dnssec: Stated::Unknown,
        ecs: Stated::Unknown,
        entries: &[
            over(Udp, &["1.1.1.2:53", "1.0.0.2:53", "[2606:4700:4700::1112]:53", "[2606:4700:4700::1002]:53"]),
            over(Tls, &["tls://security.cloudflare-dns.com (1.1.1.2, 1.0.0.2, 2606:4700:4700::1112, 2606:4700:4700::1002)"]),
            over(Https, &["https://security.cloudflare-dns.com/dns-query (1.1.1.2, 1.0.0.2, 2606:4700:4700::1112, 2606:4700:4700::1002)"]),
        ],
        privacy: "https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/",
        homepage: "https://developers.cloudflare.com/1.1.1.1/setup/#1111-for-families",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - The addresses, under "Block malware and adult content":
    //   https://developers.cloudflare.com/1.1.1.1/ip-addresses/. The names of DoT and DoH, and the
    //   filters, "malware, phishing, or (optionally) adult content":
    //   https://developers.cloudflare.com/1.1.1.1/setup/#1111-for-families. It keeps the policy of
    //   1.1.1.1. dnssec and ecs are unknown: the FAQ speaks of 1.1.1.1 alone.
    // - family.cloudflare-dns.com resolves to the four addresses, and their certificate holds the
    //   name.
    ForwarderProfile {
        id: "cloudflare-family",
        operator: "Cloudflare",
        service: "1.1.1.1 for Families, Block malware and adult content",
        filters: &[Filter::Malware, Filter::Adult],
        dnssec: Stated::Unknown,
        ecs: Stated::Unknown,
        entries: &[
            over(Udp, &["1.1.1.3:53", "1.0.0.3:53", "[2606:4700:4700::1113]:53", "[2606:4700:4700::1003]:53"]),
            over(Tls, &["tls://family.cloudflare-dns.com (1.1.1.3, 1.0.0.3, 2606:4700:4700::1113, 2606:4700:4700::1003)"]),
            over(Https, &["https://family.cloudflare-dns.com/dns-query (1.1.1.3, 1.0.0.3, 2606:4700:4700::1113, 2606:4700:4700::1003)"]),
        ],
        privacy: "https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/",
        homepage: "https://developers.cloudflare.com/1.1.1.1/setup/#1111-for-families",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - The addresses: https://developers.google.com/speed/public-dns/docs/using. DoT by the name
    //   dns.google: https://developers.google.com/speed/public-dns/docs/dns-over-tls. DoH at
    //   https://dns.google/dns-query: https://developers.google.com/speed/public-dns/docs/doh.
    // - https://developers.google.com/speed/public-dns/faq: filters none, "it does not perform
    //   blocking or filtering of any kind", but for rare blocks of a threat or of the law. dnssec,
    //   "a validating, security-aware resolver". ecs, "Google Public DNS uses ... EDNS Client
    //   Subnet".
    // - dns.google resolves to the four addresses, and the certificate on 8.8.8.8 holds the name.
    ForwarderProfile {
        id: "google",
        operator: "Google",
        service: "Google Public DNS",
        filters: &[],
        dnssec: Stated::Yes,
        ecs: Stated::Yes,
        entries: &[
            over(Udp, &["8.8.8.8:53", "8.8.4.4:53", "[2001:4860:4860::8888]:53", "[2001:4860:4860::8844]:53"]),
            over(Tls, &["tls://dns.google (8.8.8.8, 8.8.4.4, 2001:4860:4860::8888, 2001:4860:4860::8844)"]),
            over(Https, &["https://dns.google/dns-query (8.8.8.8, 8.8.4.4, 2001:4860:4860::8888, 2001:4860:4860::8844)"]),
        ],
        privacy: "https://developers.google.com/speed/public-dns/privacy",
        homepage: "https://developers.google.com/speed/public-dns",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - The addresses, the names of DoT and DoH, "Malware Blocking" and "DNSSEC Validation", under
    //   "Recommended": https://quad9.net/service/service-addresses-and-features/.
    // - ecs, "we do not transmit that data in our default service": https://quad9.net/support/faq/.
    // - dns.quad9.net resolves to the four addresses, and the certificate on 9.9.9.9 holds the
    //   name.
    ForwarderProfile {
        id: "quad9-secure",
        operator: "Quad9",
        service: "Recommended",
        filters: &[Filter::Malware],
        dnssec: Stated::Yes,
        ecs: Stated::No,
        entries: &[
            over(Udp, &["9.9.9.9:53", "149.112.112.112:53", "[2620:fe::fe]:53", "[2620:fe::9]:53"]),
            over(Tls, &["tls://dns.quad9.net (9.9.9.9, 149.112.112.112, 2620:fe::fe, 2620:fe::9)"]),
            over(Https, &["https://dns.quad9.net/dns-query (9.9.9.9, 149.112.112.112, 2620:fe::fe, 2620:fe::9)"]),
        ],
        privacy: "https://quad9.net/privacy/policy/",
        homepage: "https://quad9.net/service/service-addresses-and-features/",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - As quad9-secure, under "Secured w/ECS: Malware blocking, DNSSEC Validation, ECS enabled".
    //   The FAQ says the same: "Security blocklist, DNSSEC, EDNS Client-Subnet sent".
    // - dns11.quad9.net resolves to the four addresses, and the certificate on 9.9.9.11 holds the
    //   name.
    ForwarderProfile {
        id: "quad9-secure-ecs",
        operator: "Quad9",
        service: "Secured w/ECS",
        filters: &[Filter::Malware],
        dnssec: Stated::Yes,
        ecs: Stated::Yes,
        entries: &[
            over(Udp, &["9.9.9.11:53", "149.112.112.11:53", "[2620:fe::11]:53", "[2620:fe::fe:11]:53"]),
            over(Tls, &["tls://dns11.quad9.net (9.9.9.11, 149.112.112.11, 2620:fe::11, 2620:fe::fe:11)"]),
            over(Https, &["https://dns11.quad9.net/dns-query (9.9.9.11, 149.112.112.11, 2620:fe::11, 2620:fe::fe:11)"]),
        ],
        privacy: "https://quad9.net/privacy/policy/",
        homepage: "https://quad9.net/service/service-addresses-and-features/",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - As quad9-secure, under "Unsecured: No Malware blocking". dnssec is unknown: the page of
    //   addresses says "DNSSEC validation is enabled on all resolver addresses", and the FAQ says
    //   "DNSSEC validation on two out of three of our services". ecs is unknown: no page says.
    // - dns10.quad9.net resolves to the four addresses, and the certificate on 9.9.9.10 holds the
    //   name.
    ForwarderProfile {
        id: "quad9-unsecured",
        operator: "Quad9",
        service: "Unsecured",
        filters: &[],
        dnssec: Stated::Unknown,
        ecs: Stated::Unknown,
        entries: &[
            over(Udp, &["9.9.9.10:53", "149.112.112.10:53", "[2620:fe::10]:53", "[2620:fe::fe:10]:53"]),
            over(Tls, &["tls://dns10.quad9.net (9.9.9.10, 149.112.112.10, 2620:fe::10, 2620:fe::fe:10)"]),
            over(Https, &["https://dns10.quad9.net/dns-query (9.9.9.10, 149.112.112.10, 2620:fe::10, 2620:fe::fe:10)"]),
        ],
        privacy: "https://quad9.net/privacy/policy/",
        homepage: "https://quad9.net/service/service-addresses-and-features/",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - The addresses, the names of DoT and DoH, and "Protective resolution": "Blocks malware,
    //   phishing": https://joindns4.eu/for-public. Its footer: "Operated by Whalebone, s.r.o.".
    // - dnssec, "the resolver performs Domain Name System Security Extensions (DNSSEC) validation":
    //   section 3.2 of the policy, the page of `privacy`. ecs is unknown: no page says.
    // - protective.joindns4.eu resolves to the four addresses, and the certificate on 86.54.11.1
    //   holds the name.
    ForwarderProfile {
        id: "dns4eu-protective",
        operator: "Whalebone",
        service: "DNS4EU, Protective resolution",
        filters: &[Filter::Malware],
        dnssec: Stated::Yes,
        ecs: Stated::Unknown,
        entries: &[
            over(Udp, &["86.54.11.1:53", "86.54.11.201:53", "[2a13:1001::86:54:11:1]:53", "[2a13:1001::86:54:11:201]:53"]),
            over(Tls, &["tls://protective.joindns4.eu (86.54.11.1, 86.54.11.201, 2a13:1001::86:54:11:1, 2a13:1001::86:54:11:201)"]),
            over(Https, &["https://protective.joindns4.eu/dns-query (86.54.11.1, 86.54.11.201, 2a13:1001::86:54:11:1, 2a13:1001::86:54:11:201)"]),
        ],
        privacy: "https://legal-documents-dns4eu.s3.fr-par.scw.cloud/DNS4EU-Public-DNS-Resolver-policy-2025.pdf",
        homepage: "https://joindns4.eu/for-public",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - The addresses, the names of DoT and DoH, and "Protective resolution with child protection":
    //   "explicit content": https://joindns4.eu/for-public. Its footer: "Operated by Whalebone,
    //   s.r.o.".
    // - dnssec, "the resolver performs Domain Name System Security Extensions (DNSSEC) validation":
    //   section 3.2 of the policy, the page of `privacy`. ecs is unknown: no page says.
    // - child.joindns4.eu resolves to the four addresses, and the certificate on 86.54.11.1 holds
    //   the name.
    ForwarderProfile {
        id: "dns4eu-child",
        operator: "Whalebone",
        service: "DNS4EU, Protective resolution with child protection",
        filters: &[Filter::Malware, Filter::Adult],
        dnssec: Stated::Yes,
        ecs: Stated::Unknown,
        entries: &[
            over(Udp, &["86.54.11.12:53", "86.54.11.212:53", "[2a13:1001::86:54:11:12]:53", "[2a13:1001::86:54:11:212]:53"]),
            over(Tls, &["tls://child.joindns4.eu (86.54.11.12, 86.54.11.212, 2a13:1001::86:54:11:12, 2a13:1001::86:54:11:212)"]),
            over(Https, &["https://child.joindns4.eu/dns-query (86.54.11.12, 86.54.11.212, 2a13:1001::86:54:11:12, 2a13:1001::86:54:11:212)"]),
        ],
        privacy: "https://legal-documents-dns4eu.s3.fr-par.scw.cloud/DNS4EU-Public-DNS-Resolver-policy-2025.pdf",
        homepage: "https://joindns4.eu/for-public",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - The addresses, the names of DoT and DoH, and "Protective resolution with ad blocking":
    //   "advertising and tracking": https://joindns4.eu/for-public. Its footer: "Operated by
    //   Whalebone, s.r.o.".
    // - dnssec, "the resolver performs Domain Name System Security Extensions (DNSSEC) validation":
    //   section 3.2 of the policy, the page of `privacy`. ecs is unknown: no page says.
    // - noads.joindns4.eu resolves to the four addresses, and the certificate on 86.54.11.1 holds
    //   the name.
    ForwarderProfile {
        id: "dns4eu-noads",
        operator: "Whalebone",
        service: "DNS4EU, Protective resolution with ad blocking",
        filters: &[Filter::Malware, Filter::Ads],
        dnssec: Stated::Yes,
        ecs: Stated::Unknown,
        entries: &[
            over(Udp, &["86.54.11.13:53", "86.54.11.213:53", "[2a13:1001::86:54:11:13]:53", "[2a13:1001::86:54:11:213]:53"]),
            over(Tls, &["tls://noads.joindns4.eu (86.54.11.13, 86.54.11.213, 2a13:1001::86:54:11:13, 2a13:1001::86:54:11:213)"]),
            over(Https, &["https://noads.joindns4.eu/dns-query (86.54.11.13, 86.54.11.213, 2a13:1001::86:54:11:13, 2a13:1001::86:54:11:213)"]),
        ],
        privacy: "https://legal-documents-dns4eu.s3.fr-par.scw.cloud/DNS4EU-Public-DNS-Resolver-policy-2025.pdf",
        homepage: "https://joindns4.eu/for-public",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - The addresses, the names of DoT and DoH, and "Unfiltered resolution": "no content
    //   filtering": https://joindns4.eu/for-public. Its footer: "Operated by Whalebone, s.r.o.".
    // - dnssec, "the resolver performs Domain Name System Security Extensions (DNSSEC) validation":
    //   section 3.2 of the policy, the page of `privacy`. ecs is unknown: no page says.
    // - unfiltered.joindns4.eu resolves to the four addresses, and the certificate on 86.54.11.1
    //   holds the name.
    ForwarderProfile {
        id: "dns4eu-unfiltered",
        operator: "Whalebone",
        service: "DNS4EU, Unfiltered resolution",
        filters: &[],
        dnssec: Stated::Yes,
        ecs: Stated::Unknown,
        entries: &[
            over(Udp, &["86.54.11.100:53", "86.54.11.200:53", "[2a13:1001::86:54:11:100]:53", "[2a13:1001::86:54:11:200]:53"]),
            over(Tls, &["tls://unfiltered.joindns4.eu (86.54.11.100, 86.54.11.200, 2a13:1001::86:54:11:100, 2a13:1001::86:54:11:200)"]),
            over(Https, &["https://unfiltered.joindns4.eu/dns-query (86.54.11.100, 86.54.11.200, 2a13:1001::86:54:11:100, 2a13:1001::86:54:11:200)"]),
        ],
        privacy: "https://legal-documents-dns4eu.s3.fr-par.scw.cloud/DNS4EU-Public-DNS-Resolver-policy-2025.pdf",
        homepage: "https://joindns4.eu/for-public",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - The plain addresses, under "Unfiltered": https://docs.controld.com/docs/free-dns. The
    //   filters, "Nothing blocked": https://controld.com/free-dns. No encrypted entry: the pages
    //   give a host name for the encrypted service and no address of it.
    // - dnssec and ecs are unknown: the pages say nothing of them for the free resolvers.
    ForwarderProfile {
        id: "controld-unfiltered",
        operator: "Control D",
        service: "Free DNS Resolvers, Unfiltered",
        filters: &[],
        dnssec: Stated::Unknown,
        ecs: Stated::Unknown,
        entries: &[
            over(Udp, &["76.76.2.0:53", "76.76.10.0:53", "[2606:1a40::]:53", "[2606:1a40:1::]:53"]),
        ],
        privacy: "https://controld.com/privacy",
        homepage: "https://docs.controld.com/docs/free-dns",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - The plain addresses, under "Malware": https://docs.controld.com/docs/free-dns. The filters,
    //   "Blocks known dangerous sites": https://controld.com/free-dns. No encrypted entry: the
    //   pages give a host name for the encrypted service and no address of it.
    // - dnssec and ecs are unknown: the pages say nothing of them for the free resolvers.
    ForwarderProfile {
        id: "controld-malware",
        operator: "Control D",
        service: "Free DNS Resolvers, Malware",
        filters: &[Filter::Malware],
        dnssec: Stated::Unknown,
        ecs: Stated::Unknown,
        entries: &[
            over(Udp, &["76.76.2.1:53", "76.76.10.1:53", "[2606:1a40::1]:53", "[2606:1a40:1::1]:53"]),
        ],
        privacy: "https://controld.com/privacy",
        homepage: "https://docs.controld.com/docs/free-dns",
        as_of: "2026-11-15",
    },
    // Evidence, read on 2026-11-15:
    // - The plain addresses, under "Ads & Tracking": https://docs.controld.com/docs/free-dns. The
    //   filters, "Blocks malware, ads, and trackers": https://controld.com/free-dns. No encrypted
    //   entry: the pages give a host name for the encrypted service and no address of it.
    // - dnssec and ecs are unknown: the pages say nothing of them for the free resolvers.
    ForwarderProfile {
        id: "controld-ads",
        operator: "Control D",
        service: "Free DNS Resolvers, Ads & Tracking",
        filters: &[Filter::Malware, Filter::Ads],
        dnssec: Stated::Unknown,
        ecs: Stated::Unknown,
        entries: &[
            over(Udp, &["76.76.2.2:53", "76.76.10.2:53", "[2606:1a40::2]:53", "[2606:1a40:1::2]:53"]),
        ],
        privacy: "https://controld.com/privacy",
        homepage: "https://docs.controld.com/docs/free-dns",
        as_of: "2026-11-15",
    },
];

#[cfg(test)]
mod tests;
