//! The path of an answer as text for the query log (`10-web-console/06-query-log.md`, "What the
//! row records"). `resolver` records the path, `state` stores the text and holds its bound, and
//! `api` reads it back.

use state::telemetry::MAX_PATH_TEXT;

/// The path of an answer as the query log stores it: `{"steps": [..], "left_out": n}`
/// (`10-web-console/06-query-log.md`, "What the row records").
///
/// The text fits [`MAX_PATH_TEXT`]. Steps are dropped from the end until the
/// whole object fits, and counted in `left_out` with those that the path left out already. A step
/// is never cut, so the text always parses. One step always fits: two names of at most about 1.3
/// kilobytes each once escaped, a server of at most 259 bytes, which is an address or the name and
/// port of an upstream that a proxy reaches by its name, and fields of a fixed size.
///
/// `None` for a path with no step and nothing left out, which is a resolution that asked nobody.
pub(crate) fn path_json(path: &resolver::Path) -> Option<String> {
    const HEAD: &str = r#"{"steps":["#;
    const TAIL: &str = r#"],"left_out":"#;
    if path.steps().is_empty() && path.left_out() == 0 {
        return None;
    }
    let steps: Vec<String> = path.steps().iter().map(step_json).collect();
    // The length of the text that keeps the first `kept` steps.
    let length = |kept: usize, written: usize| {
        let dropped = u64::try_from(steps.len() - kept).unwrap_or(u64::MAX);
        let left_out = u64::from(path.left_out()).saturating_add(dropped);
        HEAD.len() + written + kept.saturating_sub(1) + TAIL.len() + left_out.to_string().len() + 1
    };
    let mut written: usize = steps.iter().map(String::len).sum();
    let mut kept = steps.len();
    while kept > 0 && length(kept, written) > MAX_PATH_TEXT {
        kept -= 1;
        written -= steps[kept].len();
    }
    let dropped = u32::try_from(steps.len() - kept).unwrap_or(u32::MAX);
    let mut text = String::with_capacity(length(kept, written));
    text.push_str(HEAD);
    text.push_str(&steps[..kept].join(","));
    text.push_str(TAIL);
    text.push_str(&path.left_out().saturating_add(dropped).to_string());
    text.push('}');
    Some(text)
}

/// One step of a path, as one JSON object. `zone` is left out where the step has none, which is
/// every step of the forwarding mode.
fn step_json(step: &resolver::path::Step) -> String {
    let mut object = serde_json::Map::new();
    object.insert(String::from("server"), step.server.to_string().into());
    object.insert(String::from("protocol"), step.protocol.label().into());
    if let Some(zone) = &step.zone {
        object.insert(String::from("zone"), zone.to_string().into());
    }
    object.insert(String::from("name"), step.name.to_string().into());
    object.insert(String::from("qtype"), step.qtype.value().into());
    object.insert(
        String::from("answer"),
        step.outcome.label().into_owned().into(),
    );
    object.insert(String::from("queries"), step.queries.into());
    object.insert(
        String::from("elapsed_us"),
        u64::try_from(step.elapsed.as_micros())
            .unwrap_or(u64::MAX)
            .into(),
    );
    object.insert(String::from("for"), step.purpose.label().into());
    serde_json::Value::Object(object).to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;

    use dns_proto::{Name, Rcode, RecordType};
    use resolver::UpstreamProtocol;
    use resolver::path::{Outcome, Path, Purpose, Step};
    use tadoru_core::Destination;

    use super::*;

    /// The text of `steps` and `left_out`, framed here rather than by `path_json`.
    fn whole(steps: &[Step], left_out: u32) -> String {
        let steps: Vec<String> = steps.iter().map(step_json).collect();
        format!(r#"{{"steps":[{}],"left_out":{left_out}}}"#, steps.join(","))
    }

    /// A step of the walk to `192.0.2.1` for `name` in `zone`.
    fn step(zone: &str, name: &str) -> Step {
        Step {
            server: Destination::Address(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                53,
            )),
            protocol: UpstreamProtocol::Udp,
            zone: Some(Name::from_text(zone).unwrap()),
            name: Name::from_text(name).unwrap(),
            qtype: RecordType::A,
            outcome: Outcome::Referral,
            queries: 1,
            elapsed: Duration::from_micros(11_873),
            purpose: Purpose::Answer,
        }
    }

    fn path_of(steps: &[Step]) -> Path {
        let mut path = Path::new();
        for step in steps {
            path.record(|| step.clone());
        }
        path
    }

    /// Steps whose whole text is exactly `length` bytes: plain steps, and a last one whose name
    /// takes up the rest in three labels.
    fn steps_of_length(length: usize) -> Vec<Step> {
        let base = step("zone.example.", "host.zone.example.");
        let last = |extra: usize| {
            let sizes = [1 + extra.min(62), 1 + extra.saturating_sub(62).min(62), {
                1 + extra.saturating_sub(124)
            }];
            let labels: Vec<String> = sizes.iter().map(|size| "a".repeat(*size)).collect();
            step("zone.example.", &format!("{}.", labels.join(".")))
        };
        let mut steps = vec![last(0)];
        while whole(
            &[vec![base.clone(); steps.len()], vec![last(0)]].concat(),
            0,
        )
        .len()
            <= length
        {
            steps.push(base.clone());
        }
        steps.truncate(steps.len() - 1);
        let short = whole(&[steps.clone(), vec![last(0)]].concat(), 0).len();
        steps.push(last(length - short));
        assert_eq!(whole(&steps, 0).len(), length);
        steps
    }

    /// A path whose text is exactly [`MAX_PATH_TEXT`] keeps every step. One byte more drops the
    /// last step whole and counts it. Breaks: compare with `>=`, and the first drops a step.
    /// Leave the count of the dropped steps out of `left_out`, and the second says 0.
    #[test]
    fn a_path_at_the_bound_keeps_every_step_and_one_byte_more_drops_the_last() {
        let steps = steps_of_length(MAX_PATH_TEXT);
        assert!(steps.len() < resolver::path::MAX_STEPS, "{}", steps.len());
        let text = path_json(&path_of(&steps)).unwrap();
        assert_eq!(text, whole(&steps, 0));
        assert_eq!(text.len(), MAX_PATH_TEXT);

        let steps = steps_of_length(MAX_PATH_TEXT + 1);
        let text = path_json(&path_of(&steps)).unwrap();
        assert_eq!(text, whole(&steps[..steps.len() - 1], 1));
    }

    /// The longest steps there are, with two names of 255 bytes that each escape to about 1.3
    /// kilobytes: three of them fit, and the rest are counted beside the steps that the path left
    /// out past [`resolver::path::MAX_STEPS`]. The text parses whole. Break: cut the text at the
    /// bound, and it does not parse.
    #[test]
    fn the_longest_steps_keep_a_prefix_and_count_the_rest() {
        let label = "\\200".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}.", "\\200".repeat(61));
        let big = step(&longest, &longest);
        let mut path = Path::new();
        for _ in 0..70 {
            path.record(|| big.clone());
        }
        assert_eq!(path.left_out(), 6);
        let text = path_json(&path).unwrap();
        assert!(text.len() <= MAX_PATH_TEXT, "{}", text.len());
        assert_eq!(text, whole(&path.steps()[..3], 6 + 61));
        let read: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(read["steps"][0]["name"], longest);
    }

    /// A path that asked nobody has no text, an empty child absorbed included. One with steps left
    /// out and none kept has one, which says how many. Break: answer `None` for a path with no
    /// step, and the second is lost.
    #[test]
    fn a_path_with_nothing_in_it_has_no_text() {
        assert_eq!(path_json(&Path::new()), None);
        let mut empty = Path::new();
        empty.absorb(Path::new(), Purpose::Lookup);
        assert_eq!(path_json(&empty), None);

        let mut full = Path::new();
        for _ in 0..resolver::path::MAX_STEPS {
            full.record(|| step("example.", "a.example."));
        }
        // A child of a full path has no room, so it counts what it records.
        let mut counted = full.nested();
        counted.record(|| step("example.", "a.example."));
        assert_eq!(
            path_json(&counted).as_deref(),
            Some(r#"{"steps":[],"left_out":1}"#)
        );
    }

    /// The words of `protocol` and `for` are those that `api` reads as the enums of its schema,
    /// `QueryStepProtocol` and `QueryStepPurpose`, which a word it does not know makes the whole
    /// path absent. Each `match` names every variant, so a new protocol or purpose stops the build
    /// here until the schema has its word too.
    #[test]
    fn the_words_of_a_step_are_those_of_the_schema_of_the_api() {
        let protocol = |protocol| match protocol {
            UpstreamProtocol::Udp => "udp",
            UpstreamProtocol::Tcp => "tcp",
            UpstreamProtocol::Tls => "tls",
            UpstreamProtocol::Https => "https",
            UpstreamProtocol::Quic => "quic",
            UpstreamProtocol::Http3 => "h3",
        };
        for each in UpstreamProtocol::ALL {
            assert_eq!(each.label(), protocol(each));
        }
        let purpose = |purpose| match purpose {
            Purpose::Answer => "answer",
            Purpose::Lookup => "lookup",
            Purpose::Chain => "chain",
            Purpose::Probe => "probe",
        };
        for each in [
            Purpose::Answer,
            Purpose::Lookup,
            Purpose::Chain,
            Purpose::Probe,
        ] {
            assert_eq!(each.label(), purpose(each));
        }
    }

    /// A small generator, so the property test needs no crate and repeats from its seed.
    struct Random(u64);

    impl Random {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }

        /// A name of one to four labels, each of plain letters or of bytes that escape.
        fn name(&mut self) -> Name<'static> {
            loop {
                let labels: Vec<String> = (0..1 + self.below(4))
                    .map(|_| {
                        let size = 1 + self.below(63);
                        match self.below(3) {
                            0 => (0..size)
                                .map(|_| format!("\\{:03}", self.below(256)))
                                .collect(),
                            _ => (0..size)
                                .map(|_| char::from(b'a' + u8::try_from(self.below(26)).unwrap()))
                                .collect(),
                        }
                    })
                    .collect();
                if let Some(name) = Name::from_text(&format!("{}.", labels.join("."))) {
                    return name;
                }
            }
        }

        /// A host name of letters, of up to 253 octets in labels of up to 63, as the name of an
        /// upstream that a proxy reaches by its name.
        fn host(&mut self) -> tadoru_core::HostName {
            let mut text = String::new();
            loop {
                let size = usize::try_from(self.below(63)).unwrap() + 1;
                let label: String = (0..size)
                    .map(|_| char::from(b'a' + u8::try_from(self.below(26)).unwrap()))
                    .collect();
                let longer = match text.is_empty() {
                    true => label,
                    false => format!("{text}.{label}"),
                };
                if longer.len() > 253 || (!text.is_empty() && self.below(4) == 0) {
                    break;
                }
                text = longer;
            }
            match tadoru_core::PeerName::parse(&text) {
                Some(tadoru_core::PeerName::Host(host)) => host,
                _ => panic!("{text} is no host name"),
            }
        }

        fn step(&mut self) -> Step {
            let port = u16::try_from(self.below(65_536)).unwrap();
            let server = match self.below(3) {
                0 => Destination::Address(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(u32::try_from(self.below(1 << 32)).unwrap())),
                    port,
                )),
                1 => Destination::Address(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(u128::from(self.next()) << 64)),
                    port,
                )),
                _ => Destination::Name {
                    host: self.host(),
                    port,
                },
            };
            let protocols = UpstreamProtocol::ALL;
            let outcomes = [
                Outcome::Answer,
                Outcome::Referral,
                Outcome::NoData,
                Outcome::NxDomain,
                Outcome::Code(Rcode::SERVFAIL),
                Outcome::Unusable,
                Outcome::Timeout,
                Outcome::Failed,
                Outcome::Lost,
            ];
            let purposes = [
                Purpose::Answer,
                Purpose::Lookup,
                Purpose::Chain,
                Purpose::Probe,
            ];
            let pick = |random: &mut Self, count: usize| {
                usize::try_from(random.below(u64::try_from(count).unwrap())).unwrap()
            };
            Step {
                server,
                protocol: protocols[pick(self, protocols.len())],
                zone: (self.below(2) == 0).then(|| self.name()),
                name: self.name(),
                qtype: RecordType::new(u16::try_from(self.below(65_536)).unwrap()),
                outcome: outcomes[pick(self, outcomes.len())],
                queries: u32::try_from(self.below(1 << 32)).unwrap(),
                elapsed: match self.below(8) {
                    0 => Duration::MAX,
                    _ => Duration::from_micros(self.next()),
                },
                purpose: purposes[pick(self, purposes.len())],
            }
        }
    }

    /// Random paths of 0 to 80 steps with long escaped names, and servers that are an address or
    /// the name of an upstream that a proxy reaches by its name, of up to 253 octets: the text never passes the bound and
    /// always parses, its steps are the first steps of the path, as each one writes alone,
    /// `left_out` is that of the path and the steps dropped, and one step more would not fit.
    /// Breaks: leave the commas out of the length, and a text passes the bound. Drop one step too
    /// many, and the last check fails.
    #[test]
    fn a_random_path_fits_parses_and_keeps_a_prefix() {
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        let mut dropping = 0;
        for round in 0..400 {
            let mut path = Path::new();
            for _ in 0..random.below(81) {
                let step = random.step();
                path.record(|| step);
            }
            let Some(text) = path_json(&path) else {
                assert!(path.steps().is_empty() && path.left_out() == 0, "{round}");
                continue;
            };
            assert!(text.len() <= MAX_PATH_TEXT, "{round}: {}", text.len());
            let read: serde_json::Value = serde_json::from_str(&text).unwrap();
            let written = read["steps"].as_array().unwrap();
            let kept = written.len();
            assert!(kept >= 1 || path.steps().is_empty(), "{round}");
            for (step, written) in path.steps().iter().zip(written) {
                let alone: serde_json::Value = serde_json::from_str(&step_json(step)).unwrap();
                assert_eq!(*written, alone, "{round}");
                assert_eq!(written["server"], step.server.to_string(), "{round}");
                assert_eq!(written["name"], step.name.to_string(), "{round}");
                assert_eq!(written["for"], step.purpose.label(), "{round}");
            }
            let dropped = path.steps().len() - kept;
            let left_out = read["left_out"].as_u64().unwrap();
            assert_eq!(
                left_out,
                u64::from(path.left_out()) + u64::try_from(dropped).unwrap(),
                "{round}"
            );
            if dropped > 0 {
                dropping += 1;
                let more = whole(&path.steps()[..=kept], u32::try_from(left_out).unwrap() - 1);
                assert!(
                    more.len() > MAX_PATH_TEXT,
                    "{round}: a step that fits was dropped"
                );
            }
        }
        assert!(dropping > 50, "too few paths dropped steps: {dropping}");
    }
}
