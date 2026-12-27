//! The refusals of `validate_unrouted`, held one by one, with the setting, the line, the rule and the
//! text of each, by literals, and the order in which they are given.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use crate::error::ConfigError;
use crate::raw;
use crate::server::Server;

/// One refusal of the check: the keys that its text writes, the text, and what the refusal says.
struct Fault {
    keys: &'static [&'static str],
    toml: &'static str,
    setting: &'static str,
    problem: &'static str,
}

/// The refusals in the order in which the check gives them: of two faults in one file, the one
/// that comes first in this list is the one that is refused.
const FAULTS: &[Fault] = &[
    Fault {
        keys: &["forwarders"],
        toml: r#"forwarders = ["1.1.1.1","1.1.1.2","1.1.1.3","1.1.1.4","1.1.1.5","1.1.1.6","1.1.1.7","1.1.1.8","1.1.1.9"]"#,
        setting: "forwarders",
        problem: "holds 9 entries, and this file carries 8",
    },
    Fault {
        keys: &["forwarders"],
        toml: r#"forwarders = ["1.1.1.1", "dns.example"]"#,
        setting: "forwarders[1]",
        problem: "the entry is not an address. Write an IP address, with a port after it or left out to use 53. A name is not accepted, because resolving one needs the resolver this file configures",
    },
    Fault {
        keys: &["resolution", "forwarders"],
        toml: "resolution = \"recurse\"\nforwarders = [\"1.1.1.1\"]",
        setting: "resolution",
        problem: "recurse walks from the root, and forwarders names resolvers to hand every question to. Write one of them: remove forwarders to recurse, or set resolution to forward",
    },
    Fault {
        keys: &["resolution"],
        toml: r#"resolution = "walk""#,
        setting: "resolution",
        problem: "walk is not a mode. Write forward or recurse",
    },
    Fault {
        keys: &["qname_minimization"],
        toml: r#"qname_minimization = "loose""#,
        setting: "qname_minimization",
        problem: "loose is not a mode. Write relaxed, strict or off",
    },
    Fault {
        keys: &["dnssec_sha1"],
        toml: r#"dnssec_sha1 = "maybe""#,
        setting: "dnssec_sha1",
        problem: r#"is "maybe", and the words are validate or insecure"#,
    },
    Fault {
        keys: &["root_hints"],
        toml: r#"root_hints = []"#,
        setting: "root_hints",
        problem: "is empty, and a recursive server with no way to reach a root answers nothing. Leave it out to use the list built into the server",
    },
    Fault {
        keys: &["delegation_bytes"],
        toml: r#"delegation_bytes = 1000"#,
        setting: "delegation_bytes",
        problem: "1000 bytes is below 524288 bytes",
    },
    Fault {
        keys: &["resolution_deadline_ms"],
        toml: r#"resolution_deadline_ms = 99"#,
        setting: "resolution_deadline_ms",
        problem: "99 milliseconds is outside 100 to 10000 milliseconds",
    },
    Fault {
        keys: &["upstream_timeout_ms"],
        toml: r#"upstream_timeout_ms = 99"#,
        setting: "upstream_timeout_ms",
        problem: "99 milliseconds is outside 100 to 10000 milliseconds",
    },
    Fault {
        keys: &["upstream_timeout_ms", "resolution_deadline_ms"],
        toml: "upstream_timeout_ms = 5000\nresolution_deadline_ms = 1000",
        setting: "upstream_timeout_ms",
        problem: "5000 milliseconds is more than resolution_deadline_ms, which is 1000 milliseconds",
    },
    Fault {
        keys: &["max_retries"],
        toml: r#"max_retries = 11"#,
        setting: "max_retries",
        problem: "11 is outside 0 to 10",
    },
    Fault {
        keys: &["forwarder_timeout_ms"],
        toml: r#"forwarder_timeout_ms = 99"#,
        setting: "forwarder_timeout_ms",
        problem: "99 milliseconds is outside 100 to 10000 milliseconds",
    },
    Fault {
        keys: &[
            "forwarder_timeout_ms",
            "resolution_deadline_ms",
            "upstream_timeout_ms",
        ],
        toml: "forwarder_timeout_ms = 5000\nresolution_deadline_ms = 1000\nupstream_timeout_ms = 100",
        setting: "forwarder_timeout_ms",
        problem: "5000 milliseconds is more than resolution_deadline_ms, which is 1000 milliseconds",
    },
    Fault {
        keys: &["forwarder_retries"],
        toml: r#"forwarder_retries = 11"#,
        setting: "forwarder_retries",
        problem: "11 is outside 0 to 10",
    },
    Fault {
        keys: &["forwarder_concurrency"],
        toml: r#"forwarder_concurrency = 3"#,
        setting: "forwarder_concurrency",
        problem: "3 is outside 1 to 2",
    },
    Fault {
        keys: &["latency_alpha"],
        toml: r#"latency_alpha = 101"#,
        setting: "latency_alpha",
        problem: "101 hundredths is outside 1 to 100 hundredths",
    },
    Fault {
        keys: &["cache_bytes"],
        toml: r#"cache_bytes = 100"#,
        setting: "cache_bytes",
        problem: "100 bytes is below 32768 bytes",
    },
    Fault {
        keys: &["minimum_ttl"],
        toml: r#"minimum_ttl = 86401"#,
        setting: "minimum_ttl",
        problem: "86401 seconds is outside 0 to 86400 seconds",
    },
    Fault {
        keys: &["maximum_ttl"],
        toml: r#"maximum_ttl = 59"#,
        setting: "maximum_ttl",
        problem: "59 seconds is outside 60 to 604800 seconds",
    },
    Fault {
        keys: &["minimum_ttl", "maximum_ttl"],
        toml: "minimum_ttl = 100\nmaximum_ttl = 60",
        setting: "minimum_ttl",
        problem: "100 seconds is more than maximum_ttl, which is 60 seconds",
    },
    Fault {
        keys: &["failure_ttl"],
        toml: r#"failure_ttl = 0"#,
        setting: "failure_ttl",
        problem: "0 seconds is outside 1 to 300 seconds",
    },
    Fault {
        keys: &["denial_without_soa_ttl"],
        toml: r#"denial_without_soa_ttl = 301"#,
        setting: "denial_without_soa_ttl",
        problem: "301 seconds is outside 0 to 300 seconds",
    },
    Fault {
        keys: &["stale_ttl"],
        toml: r#"stale_ttl = 604801"#,
        setting: "stale_ttl",
        problem: "604801 seconds is outside 0 to 604800 seconds",
    },
    Fault {
        keys: &["stale_answer_ttl"],
        toml: r#"stale_answer_ttl = 0"#,
        setting: "stale_answer_ttl",
        problem: "0 seconds is outside 1 to 300 seconds",
    },
    Fault {
        keys: &["stale_reset_ttl"],
        toml: r#"stale_reset_ttl = 0"#,
        setting: "stale_reset_ttl",
        problem: "0 seconds is outside 1 to 300 seconds",
    },
    Fault {
        keys: &["stale_max_wait_ms"],
        toml: r#"stale_max_wait_ms = 1801"#,
        setting: "stale_max_wait_ms",
        problem: "1801 milliseconds is outside 0 to 1800 milliseconds",
    },
    Fault {
        keys: &["prefetch_trigger_percent"],
        toml: r#"prefetch_trigger_percent = 51"#,
        setting: "prefetch_trigger_percent",
        problem: "51 percent is outside 0 to 50 percent",
    },
    Fault {
        keys: &["prefetch_minimum_ttl"],
        toml: r#"prefetch_minimum_ttl = 0"#,
        setting: "prefetch_minimum_ttl",
        problem: "0 seconds is outside 1 to 86400 seconds",
    },
    Fault {
        keys: &["prefetch_minimum_ttl", "maximum_ttl"],
        toml: "prefetch_minimum_ttl = 100\nmaximum_ttl = 60",
        setting: "prefetch_minimum_ttl",
        problem: "100 seconds is more than maximum_ttl, which is 60 seconds",
    },
    Fault {
        keys: &["ecs_send"],
        toml: r#"ecs_send = "24""#,
        setting: "ecs_send",
        problem: r#"is "24", and it takes "off" or two prefix lengths such as "24/56": 1 to 32 bits of an IPv4 address and 1 to 128 of an IPv6 one"#,
    },
    Fault {
        keys: &["ecs_accept"],
        toml: r#"ecs_accept = "always""#,
        setting: "ecs_accept",
        problem: r#"is "always", and it takes "off" or "trusted""#,
    },
    Fault {
        keys: &["ecs_exclude"],
        toml: r#"ecs_exclude = ["n0.example","n1.example","n2.example","n3.example","n4.example","n5.example","n6.example","n7.example","n8.example","n9.example","n10.example","n11.example","n12.example","n13.example","n14.example","n15.example","n16.example","n17.example","n18.example","n19.example","n20.example","n21.example","n22.example","n23.example","n24.example","n25.example","n26.example","n27.example","n28.example","n29.example","n30.example","n31.example","n32.example","n33.example","n34.example","n35.example","n36.example","n37.example","n38.example","n39.example","n40.example","n41.example","n42.example","n43.example","n44.example","n45.example","n46.example","n47.example","n48.example","n49.example","n50.example","n51.example","n52.example","n53.example","n54.example","n55.example","n56.example","n57.example","n58.example","n59.example","n60.example","n61.example","n62.example","n63.example","n64.example"]"#,
        setting: "ecs_exclude",
        problem: "holds 65 names, and this file carries 64",
    },
    Fault {
        keys: &["ecs_exclude"],
        toml: r#"ecs_exclude = ["a..b"]"#,
        setting: "ecs_exclude",
        problem: "a..b is not a name",
    },
    Fault {
        keys: &["ecs_network"],
        toml: r#"ecs_network = ["a network"]"#,
        setting: "ecs_network",
        problem: "a network is not an address or a prefix",
    },
    Fault {
        keys: &["lame_interval_minutes"],
        toml: r#"lame_interval_minutes = 29"#,
        setting: "lame_interval_minutes",
        problem: "29 minutes is outside 30 to 1440 minutes",
    },
    Fault {
        keys: &["rebind_allow"],
        toml: r#"rebind_allow = ["n0.example","n1.example","n2.example","n3.example","n4.example","n5.example","n6.example","n7.example","n8.example","n9.example","n10.example","n11.example","n12.example","n13.example","n14.example","n15.example","n16.example","n17.example","n18.example","n19.example","n20.example","n21.example","n22.example","n23.example","n24.example","n25.example","n26.example","n27.example","n28.example","n29.example","n30.example","n31.example","n32.example","n33.example","n34.example","n35.example","n36.example","n37.example","n38.example","n39.example","n40.example","n41.example","n42.example","n43.example","n44.example","n45.example","n46.example","n47.example","n48.example","n49.example","n50.example","n51.example","n52.example","n53.example","n54.example","n55.example","n56.example","n57.example","n58.example","n59.example","n60.example","n61.example","n62.example","n63.example","n64.example"]"#,
        setting: "rebind_allow",
        problem: "holds 65 names, and this file carries 64",
    },
    Fault {
        keys: &["rebind_allow"],
        toml: r#"rebind_allow = ["a..b"]"#,
        setting: "rebind_allow",
        problem: "a..b is not a name",
    },
    Fault {
        keys: &["rebind_inside"],
        toml: r#"rebind_inside = ["10.0.0.0/16","10.1.0.0/16","10.2.0.0/16","10.3.0.0/16","10.4.0.0/16","10.5.0.0/16","10.6.0.0/16","10.7.0.0/16","10.8.0.0/16","10.9.0.0/16","10.10.0.0/16","10.11.0.0/16","10.12.0.0/16","10.13.0.0/16","10.14.0.0/16","10.15.0.0/16","10.16.0.0/16"]"#,
        setting: "rebind_inside",
        problem: "holds 17 entries, and this file carries 16",
    },
    Fault {
        keys: &["rebind_inside"],
        toml: r#"rebind_inside = ["house"]"#,
        setting: "rebind_inside",
        problem: "house is not an address or a prefix",
    },
    Fault {
        keys: &["rebind_inside"],
        toml: r#"rebind_inside = ["0.0.0.0/0"]"#,
        setting: "rebind_inside",
        problem: "0.0.0.0/0 holds every address of its family, and this server would refuse every answer that carries one",
    },
    Fault {
        keys: &["rebind_inside"],
        toml: r#"rebind_inside = ["::ffff:10.0.0.0/104"]"#,
        setting: "rebind_inside",
        problem: "::ffff:10.0.0.0/104 is inside the part of IPv6 that holds an IPv4 address. This check reads such an answer as the IPv4 address it carries, so write that range in its IPv4 form instead",
    },
    Fault {
        keys: &["rebind_inside"],
        toml: r#"rebind_inside = ["10.0.0.0/8", "10.0.0.0/8"]"#,
        setting: "rebind_inside",
        problem: "10.0.0.0/8 is named twice, and one prefix holds an address once",
    },
    Fault {
        keys: &["rebind_nat64"],
        toml: r#"rebind_nat64 = ["2001:db8:1::/48","2001:db8:2::/48","2001:db8:3::/48","2001:db8:4::/48","2001:db8:5::/48"]"#,
        setting: "rebind_nat64",
        problem: "holds 5 entries, and this file carries 4",
    },
    Fault {
        keys: &["rebind_nat64"],
        toml: r#"rebind_nat64 = ["house"]"#,
        setting: "rebind_nat64",
        problem: "house is not a prefix",
    },
    Fault {
        keys: &["rebind_nat64"],
        toml: r#"rebind_nat64 = ["192.0.2.0/32"]"#,
        setting: "rebind_nat64",
        problem: "192.0.2.0 is not a NAT64 prefix. It has to be an IPv6 prefix of length 32, 40, 48, 56, 64 or 96, which is where RFC 6052 puts the IPv4 address",
    },
    Fault {
        keys: &["rebind_nat64"],
        toml: r#"rebind_nat64 = ["64:ff9b::/80"]"#,
        setting: "rebind_nat64",
        problem: "64:ff9b::/80 is not a NAT64 prefix. It has to be an IPv6 prefix of length 32, 40, 48, 56, 64 or 96, which is where RFC 6052 puts the IPv4 address",
    },
    Fault {
        keys: &["rebind_nat64"],
        toml: r#"rebind_nat64 = ["64:ff9b:1::/48", "64:ff9b:1::/48"]"#,
        setting: "rebind_nat64",
        problem: "64:ff9b:1::/48 is named twice, and one prefix holds an address once",
    },
    Fault {
        keys: &["rebind_nat64"],
        toml: r#"rebind_nat64 = ["64:ff9b::/32"]"#,
        setting: "rebind_nat64",
        problem: "64:ff9b::/32 reaches the well-known prefix, which is 64:ff9b::/96 and no other length",
    },
    Fault {
        keys: &["rebind_nat64"],
        toml: r#"rebind_nat64 = ["2001:db8:0:0:ff00::/96"]"#,
        setting: "rebind_nat64",
        problem: "2001:db8:0:0:ff00::/96 fills the octet RFC 6052 section 2.2 reserves, which is bits 64 to 71, and no translated address carries it",
    },
    Fault {
        keys: &["rebind_nat64"],
        toml: r#"rebind_nat64 = ["fe80::/64"]"#,
        setting: "rebind_nat64",
        problem: "fe80::/64 is not a prefix a translator can have. It has to be 64:ff9b::/96, or inside 64:ff9b:1::/48 (RFC 8215), or a global unicast prefix inside 2000::/3",
    },
    Fault {
        keys: &["rebind_nat64"],
        toml: r#"rebind_nat64 = ["2002:1::/48"]"#,
        setting: "rebind_nat64",
        problem: "2002:1::/48 is inside 2002::/16, whose addresses carry an IPv4 address of their own (6to4 or Teredo), so it is not a prefix a translator uses",
    },
    Fault {
        keys: &["rebind_nat64"],
        toml: r#"rebind_nat64 = ["2a00:1::/32", "2a00:1:1::/48"]"#,
        setting: "rebind_nat64",
        problem: "2a00:1:1::/48 and 2a00:1::/32 hold the same addresses, and each one reads a different address out of them",
    },
    Fault {
        keys: &["rebind_nat64", "rebind_inside"],
        toml: "rebind_nat64 = [\"2a00:1::/32\"]\nrebind_inside = [\"2a00:1:1::/48\"]",
        setting: "rebind_nat64",
        problem: "2a00:1::/32 holds 2a00:1:1::/48, which rebind_inside names, and a translated address is read before that list. Narrow this prefix to the one your translator uses",
    },
    Fault {
        keys: &["retention_mib"],
        toml: r#"retention_mib = 63"#,
        setting: "retention_mib",
        problem: "63 MiB is outside 64 to 262144 MiB",
    },
    Fault {
        keys: &["stats_retention_days"],
        toml: r#"stats_retention_days = 29"#,
        setting: "stats_retention_days",
        problem: "29 days is outside 30 to 3650 days",
    },
    Fault {
        keys: &["ipv6"],
        toml: r#"ipv6 = "both""#,
        setting: "ipv6",
        problem: r#"is "both", and it takes "enabled", "disabled" or "preferred""#,
    },
    Fault {
        keys: &["max_concurrent_resolutions"],
        toml: r#"max_concurrent_resolutions = 0"#,
        setting: "max_concurrent_resolutions",
        problem: "0 is outside 1 to 1024",
    },
    Fault {
        keys: &["recursion_parallel"],
        toml: r#"recursion_parallel = 4"#,
        setting: "recursion_parallel",
        problem: "4 is outside 1 to 3",
    },
    Fault {
        keys: &["rate_queries_per_minute"],
        toml: r#"rate_queries_per_minute = 1000001"#,
        setting: "rate_queries_per_minute",
        problem: "1000001 is outside 0 to 1000000",
    },
    Fault {
        keys: &["rate_udp_queries_per_minute"],
        toml: r#"rate_udp_queries_per_minute = 1000001"#,
        setting: "rate_udp_queries_per_minute",
        problem: "1000001 is outside 0 to 1000000",
    },
    Fault {
        keys: &["rate_stranger_answers_per_minute"],
        toml: r#"rate_stranger_answers_per_minute = 1000001"#,
        setting: "rate_stranger_answers_per_minute",
        problem: "1000001 is outside 0 to 1000000",
    },
    Fault {
        keys: &["rate_stranger_answers_per_second"],
        toml: r#"rate_stranger_answers_per_second = 1000001"#,
        setting: "rate_stranger_answers_per_second",
        problem: "1000001 is outside 0 to 1000000",
    },
    Fault {
        keys: &["rate_resolutions_per_minute"],
        toml: r#"rate_resolutions_per_minute = 100001"#,
        setting: "rate_resolutions_per_minute",
        problem: "100001 is outside 0 to 100000",
    },
    Fault {
        keys: &["rate_resolutions_in_flight"],
        toml: r#"rate_resolutions_in_flight = 1001"#,
        setting: "rate_resolutions_in_flight",
        problem: "1001 is outside 0 to 1000",
    },
    Fault {
        keys: &["rate_connections"],
        toml: r#"rate_connections = 1001"#,
        setting: "rate_connections",
        problem: "1001 is outside 0 to 1000",
    },
    Fault {
        keys: &["rate_window_minutes"],
        toml: r#"rate_window_minutes = 61"#,
        setting: "rate_window_minutes",
        problem: "61 minutes is outside 1 to 60 minutes",
    },
    Fault {
        keys: &["rate_prefix"],
        toml: r#"rate_prefix = "24""#,
        setting: "rate_prefix",
        problem: r#"is "24", and it takes two prefix lengths such as "24/56": 8 to 32 bits of an IPv4 address and 32 to 128 of an IPv6 one"#,
    },
    Fault {
        keys: &["edns_answer_payload"],
        toml: r#"edns_answer_payload = 511"#,
        setting: "edns_answer_payload",
        problem: "511 bytes is outside 512 to 4096 bytes",
    },
    Fault {
        keys: &["edns_upstream_payload"],
        toml: r#"edns_upstream_payload = 511"#,
        setting: "edns_upstream_payload",
        problem: "511 bytes is outside 512 to 4096 bytes",
    },
    Fault {
        keys: &["forward"],
        toml: r#"forward = [{ to = ["10.0.0.1"] }]"#,
        setting: "forward[0].suffix",
        problem: "is missing, and a forward says which names it is about",
    },
    Fault {
        keys: &["negative_trust_anchor"],
        toml: r#"negative_trust_anchor = [{ }]"#,
        setting: "negative_trust_anchor[0].suffix",
        problem: "is missing, and an entry says which names it takes out of validation",
    },
    Fault {
        keys: &["retention_days"],
        toml: r#"retention_days = 0"#,
        setting: "retention_days",
        problem: "0 days is outside 1 to 3650 days",
    },
    Fault {
        keys: &["keep_one_row_in"],
        toml: r#"keep_one_row_in = 0"#,
        setting: "keep_one_row_in",
        problem: "0 is outside 1 to 1000",
    },
    Fault {
        keys: &["zones"],
        toml: r#"zones = { name_server = "." }"#,
        setting: "zones.name_server",
        problem: "is the root, and a name server has a name of its own",
    },
    Fault {
        keys: &["audit"],
        toml: r#"audit = { keep_days = 29 }"#,
        setting: "audit.keep_days",
        problem: "29 days is outside 30 to 3650 days",
    },
];

fn refused(text: &str) -> ConfigError {
    let raw: raw::Server = toml::from_str(text).expect("the test wrote valid TOML");
    Server::validate(raw, Path::new("server.toml")).expect_err(text)
}

fn says(error: &ConfigError, fault: &Fault) {
    assert_eq!(error.file, Path::new("server.toml"), "{}", fault.toml);
    assert_eq!(
        error.setting.as_deref(),
        Some(fault.setting),
        "{}",
        fault.toml
    );
    assert_eq!(error.line, None, "{}", fault.toml);
    assert!(error.rule.is_none(), "{}", fault.toml);
    assert_eq!(error.problem, fault.problem, "{}", fault.toml);
}

/// Every refusal of the check, alone in a file, gives its setting, its text, no line and no rule.
/// Break: change the words of one refusal, or drop one check.
#[test]
fn each_refusal_of_the_check_says_what_it_said() {
    for fault in FAULTS {
        says(&refused(fault.toml), fault);
    }
}

/// Of two faults in one file, the one that the check meets first is the one it refuses, for each
/// pair of faults that write different keys. Break: move one check before or after another.
#[test]
fn the_refusals_come_in_their_order() {
    for (at, first) in FAULTS.iter().enumerate() {
        for later in &FAULTS[at + 1..] {
            if first.keys.iter().any(|key| later.keys.contains(key)) {
                continue;
            }
            let text = format!("{}\n{}", later.toml, first.toml);
            says(&refused(&text), first);
        }
    }
}
