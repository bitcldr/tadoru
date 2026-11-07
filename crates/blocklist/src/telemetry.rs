//! The names of the metrics blocking publishes, and the rules that keep them consistent.
//!
//! Here rather than at each call site, because three crates emit them: `pipeline` counts a blocked
//! answer, `blocklist-sources` counts a pass, and the binary samples the gauges. A name written
//! twice is a name that gets misspelled once, and two metrics sharing a name add their values
//! together, so the graph is wrong rather than missing.
//!
//! The convention is `01-wire-format-and-transports/09-observability-skeleton.md`: a name reads
//! `dns_<subsystem>_<name>_<unit>`, and a counter ends in `_total`. The prefix names the domain
//! rather than this program, so these are `dns_blocklist_` and not `tadoru_`.
//! `02-atomic-list-compilation.md` wrote them with an `tadoru_` prefix, which is the older
//! spelling from before that convention. The convention won, and the design file says so now.

/// Rules of the action of a source in the set it is serving, a gauge. Labelled by source and by
/// action, `block` or `allow`, and the series of the other action reads 0
/// (`11-console-parity/02-allow-and-block-lists.md`).
pub const RULES: &str = "dns_blocklist_rules";

/// Bytes the compiled set of a source takes, a gauge. Labelled by source.
///
/// Beside the rule count because the two answer different questions: how much this source blocks,
/// and what it costs to hold.
pub const BYTES: &str = "dns_blocklist_bytes";

/// How long since a pass over this source last worked, in seconds. A gauge, labelled by source.
///
/// The one to alert on. A source that cannot be reached keeps serving what it had, which is right
/// for an afternoon and wrong for a month, and this is the number that says which.
///
/// Named for what it measures. `02-atomic-list-compilation.md` called it the content's age, and the
/// number this build has is the age of the last successful **check**: an origin that answers 304 for
/// a year is checked every hour and its body is a year old. Both are worth knowing, and calling the
/// first one the second would hide a dead publisher behind a fresh number. The body's own age is in
/// the artifact's record, and it arrives with the route that reports a source.
pub const CHECK_AGE: &str = "dns_blocklist_check_age_seconds";

/// Passes over a source, a counter. Labelled by source and by what the pass ended as.
///
/// The outcome label is `blocklist::record::State`, as the record spells it: `read`, `unchanged`,
/// `recompiled`, `refused`, `unreachable` or `failed`. The design named four of those, from before
/// the record had six. One name for one thing, so this follows the record.
pub const PASSES: &str = "dns_blocklist_passes_total";

/// Answers blocked, a counter. Labelled by the client group and by the source that held the rule.
///
/// The counter a person actually watches. `source` is `(entries)` for one of the operator's own
/// name rules and `(regex)` for one of their pattern rules, because neither belongs to a list.
/// `group` is the group whose policy blocked the answer, and `(hidden)` where the operator turned
/// `store_clients` off.
pub const BLOCKED: &str = "dns_blocked_total";

/// The label for a rule that came from the operator's own entries rather than a list.
///
/// The brackets are what stop it colliding with a real source. An id holds lower case letters,
/// digits and hyphens, so no source can be called this, and an operator who names a list `entries`
/// does not silently share a line with their own rules. Found by review.
pub const OWN_ENTRIES: &str = "(entries)";

/// The label for a rule that came from a pattern rather than from a name.
///
/// Its own label, and not [`OWN_ENTRIES`], because a pattern is not an entry: an operator reading
/// the counter wants to know that their `[[regex]]` rules are what block the traffic. The brackets
/// keep it apart from a source id, for the reason `OWN_ENTRIES` gives
/// (`04-blocking-and-first-deploy/07-regex-rules.md`).
pub const OWN_PATTERNS: &str = "(regex)";

/// The group label where the operator asked not to store which machine asked.
///
/// A group of one machine is that machine's name, so the label follows `store_clients` the
/// way the query log column does (`04-blocking-and-first-deploy/06-client-groups.md`). The
/// label stays rather than going, because a series that loses a label is a graph that breaks.
/// Brackets, for the reason [`OWN_ENTRIES`] gives: no group can be called this. Found by
/// review, which read the counter as a way around the switch.
pub const HIDDEN_GROUP: &str = "(hidden)";

/// Every name, for the tests below.
#[cfg(test)]
const ALL: &[&str] = &[RULES, BYTES, CHECK_AGE, PASSES, BLOCKED];

#[cfg(test)]
mod tests {
    use super::*;

    /// The names follow the convention the observability skeleton set.
    #[test]
    fn every_name_follows_the_convention() {
        for name in ALL {
            assert!(name.starts_with("dns_"), "{name} lacks the prefix");
            assert!(
                name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{name} is not lowercase with underscores"
            );
        }
        for name in [PASSES, BLOCKED] {
            assert!(name.ends_with("_total"), "{name} is a counter");
        }
        // A gauge is a number that goes up and down, so it carries no `_total`.
        for name in [RULES, BYTES, CHECK_AGE] {
            assert!(!name.ends_with("_total"), "{name} is a gauge");
        }
    }

    /// Two metrics sharing a name add their values together, and the graph is then wrong.
    #[test]
    fn no_two_metrics_share_a_name() {
        let mut seen = ALL.to_vec();
        seen.sort_unstable();
        let before = seen.len();
        seen.dedup();
        assert_eq!(seen.len(), before, "two metrics share a name");
    }

    /// These names go into dashboards, so they are asserted against literals.
    #[test]
    fn the_names_are_what_a_dashboard_expects() {
        assert_eq!(RULES, "dns_blocklist_rules");
        assert_eq!(BYTES, "dns_blocklist_bytes");
        assert_eq!(CHECK_AGE, "dns_blocklist_check_age_seconds");
        assert_eq!(PASSES, "dns_blocklist_passes_total");
        assert_eq!(BLOCKED, "dns_blocked_total");
    }

    /// The label for the operator's own rules is not a name a source can have.
    ///
    /// A source called `entries` would otherwise share its line with the operator's own rules, and
    /// the two numbers would add up into one that is about nothing. Found by review.
    #[test]
    fn the_label_for_our_own_rules_is_not_an_id() {
        assert!(
            crate::SourceId::new(OWN_ENTRIES).is_err(),
            "{OWN_ENTRIES} is an id a source can have"
        );
        assert!(crate::SourceId::new("entries").is_ok(), "and this one is");
        assert!(
            crate::SourceId::new(OWN_PATTERNS).is_err(),
            "{OWN_PATTERNS} is an id a source can have"
        );
        assert_ne!(OWN_PATTERNS, OWN_ENTRIES, "two kinds of rule, two lines");
    }

    /// Every state a record can hold is a label this build can produce.
    ///
    /// The outcome label is the record's own word for what happened. A state added without a label
    /// would leave a pass counted under nothing.
    #[test]
    fn every_state_has_a_label() {
        use crate::record::State;

        for state in [
            State::Read,
            State::Unchanged,
            State::Recompiled,
            State::Refused,
            State::Unreachable,
            State::Failed,
        ] {
            let label = state.label();
            assert!(!label.is_empty(), "{state:?} has no label");
            assert!(
                label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '-' || c == '_'),
                "{label} is not a label"
            );
        }
    }
}
