//! The compiled pattern rules of a revision, one pair of sets per group.
//!
//! This is where `[[regex]]` text becomes the sets a query reads. It needs two files in front
//! of it, because `blocking.toml` holds the rules and `clients.toml` declares the groups a
//! rule names. It runs after `cross_file`, so a rule with a typo in `groups` hears about the
//! typo rather than about a group nobody declared.
//!
//! It runs where a revision is validated, and nowhere else. A compile can fail, and the commit
//! path cannot (`command::Committed` returns nothing), so a revision that reaches the query
//! path carries sets that are built already. That is also why the result is a value rather
//! than a check: validating is building what the server will run (`command::validate`).
//!
//! Two of the five limits of `07-regex-rules.md` land here. The size of one compiled set is
//! one, because a set is what the engine refuses. The inverted rules of one group is the
//! other, because a group's number is the allow half plus the block half and no one rule
//! knows it.
//!
//! See `docs/04-blocking-and-first-deploy/07-regex-rules.md`.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use ariadne_core::GroupName;
use blocklist::pattern::MAX_INVERTED;
use blocklist::{Action, GroupPatterns, RegexRule};

use crate::blocking::Blocking;
use crate::clients::Checked;
use crate::error::ConfigError;

/// Compile the pattern rules of one revision, one pair of sets per group.
///
/// The config root is the argument rather than one file, so a refusal names the file to edit.
/// Every refusal here names `blocking.toml`, because that is where a rule is written, and it
/// names the group as well, because the group is what the rule and the other file make
/// together.
///
/// A group's inverted rules are counted before that group compiles. An inverted rule holds a
/// compiled expression of its own, so counting after the compile pays for the rules it is about
/// to refuse.
///
/// One entry per group, keyed by the group's name. The name rather than the group's position in
/// the list, because a position is right only while both lists are read together, and a caller
/// that holds this beside a group list of another revision would read one group's rules as
/// another's. Review asked for a key that cannot slip.
///
/// An `Arc` per set, so two groups that take the same rules hold the same sets. A revision whose
/// rules name no group gives every group the same pair, and sixty-four groups then compile two
/// sets rather than a hundred and twenty-eight.
pub fn compile(
    root: &Path,
    blocking: &Blocking,
    clients: &Checked,
) -> Result<BTreeMap<GroupName, GroupPatterns>, ConfigError> {
    let file = root.join(crate::blocking::FILE);
    let rules = blocking.patterns();
    let mut shared: HashMap<Key, Arc<blocklist::Patterns>> = HashMap::new();
    let mut per_group = BTreeMap::new();

    for group in clients.groups() {
        // Before the compile, and across both halves, because the limit is per group. A count
        // per half would let a group hold twice the number a query pays for.
        let inverted = rules
            .iter()
            .filter(|rule| rule.invert && rule.in_group(&group.name))
            .count();
        if inverted > MAX_INVERTED {
            return Err(ConfigError::invalid(
                &file,
                "regex",
                format!(
                    "gives the group {} {inverted} inverted rules, and this server carries {} \
                     per group",
                    group.name, MAX_INVERTED
                ),
            ));
        }

        let mut half = |action: Action| -> Result<Arc<blocklist::Patterns>, ConfigError> {
            let key = Key::of(rules, action, &group.name);
            if let Some(held) = shared.get(&key) {
                return Ok(Arc::clone(held));
            }
            let compiled = blocklist::Patterns::compile(rules.iter().cloned(), action, &group.name)
                .map_err(|error| {
                    ConfigError::invalid(
                        &file,
                        "regex",
                        format!(
                            "{error}. That is the {} half of the group {}",
                            action.word(),
                            group.name
                        ),
                    )
                })?;
            let held = Arc::new(compiled);
            shared.insert(key, Arc::clone(&held));
            Ok(held)
        };

        per_group.insert(
            group.name.clone(),
            GroupPatterns {
                allow: half(Action::Allow)?,
                block: half(Action::Block)?,
            },
        );
    }

    Ok(per_group)
}

/// The compiled sets of one group, and two empty sets where this revision has none.
///
/// [`compile`] writes one entry per group of the same revision, so an absent name is a wiring
/// error inside this server rather than a configuration somebody wrote. Two empty sets is the
/// answer that runs no pattern an operator wrote. That can block more as well as less, because
/// the allow patterns go with the block ones and a name they cancelled stays blocked by a list.
/// Review found this doc comment calling it the safer answer. There is no safe answer to a
/// missing entry, so the log line names the group and the revision at error level.
///
/// The alternative, refusing the query, turns one wiring error into an outage for every name of
/// that group. A name stays resolvable and the operator reads which group stopped testing its
/// patterns. A silent fallback made a missing entry look like a group with no rules, which
/// review named a defect.
///
/// One function rather than a lookup at each reader, so the log line and the fallback cannot
/// differ between them.
pub fn of(
    patterns: &BTreeMap<GroupName, GroupPatterns>,
    group: &GroupName,
    revision: u64,
) -> GroupPatterns {
    match patterns.get(group) {
        Some(held) => held.clone(),
        None => {
            tracing::error!(
                revision,
                group = group.as_str(),
                "this revision compiled no pattern rules for this group, so it tests none"
            );
            GroupPatterns::default()
        }
    }
}

/// What makes two compiles give the same sets.
///
/// The action and the rules the filter takes, by their `order` values. `Patterns::compile` reads
/// the group name only to filter, so two groups whose taken rules are the same list produce the
/// same sets. A revision whose rules name no group hits this for every group after the first.
///
/// The `order` values rather than the patterns, because an `order` is a `u32` and a pattern is
/// up to a kilobyte of text. Two rules cannot share an `order` inside one file, because the
/// reader numbers them by position.
///
/// The action as the word it is written with, because that word is what names it in the file and
/// [`Action`] is not a key type.
#[derive(PartialEq, Eq, Hash)]
struct Key {
    action: &'static str,
    taken: Vec<u32>,
}

impl Key {
    fn of(rules: &[Arc<RegexRule>], action: Action, group: &GroupName) -> Self {
        Self {
            action: action.word(),
            taken: rules
                .iter()
                .filter(|rule| rule.action == action && rule.in_group(group))
                .map(|rule| rule.order)
                .collect(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn root() -> &'static Path {
        Path::new("/etc/ariadne")
    }

    fn blocking(text: &str) -> Blocking {
        Blocking::from_text(text, Path::new(crate::blocking::FILE)).expect("valid blocking.toml")
    }

    fn clients(text: &str) -> Checked {
        crate::clients::from_text(text, Path::new(crate::clients::FILE))
            .expect("valid clients.toml")
    }

    /// Pattern rules, one per line of the arguments: the action, whether it is inverted, and the
    /// group it names.
    fn rules(each: &[(&str, bool, Option<&str>)]) -> Blocking {
        let mut text = String::new();
        for (at, (action, invert, group)) in each.iter().enumerate() {
            text.push_str(&format!(
                "[[regex]]\npattern = \"^a{at}\\\\.\"\naction = \"{action}\"\ninvert = {invert}\n"
            ));
            if let Some(name) = group {
                text.push_str(&format!("groups = [\"{name}\"]\n"));
            }
        }
        blocking(&text)
    }

    /// The name of the group every revision has, for a test that reads one entry.
    fn default_group() -> GroupName {
        Checked::default()
            .groups()
            .first()
            .expect("every revision has one group")
            .name
            .clone()
    }

    /// A revision with no rules gives every group two empty sets.
    #[test]
    fn a_revision_with_no_rules_compiles_to_nothing() {
        let compiled = compile(root(), &blocking(""), &Checked::default()).expect("no rules");
        assert_eq!(compiled.len(), 1);
        let held = &compiled[&default_group()];
        assert!(held.block.is_empty());
        assert!(held.allow.is_empty());
    }

    /// One entry per group, under the group's own name, and the rule lands in the group it names.
    #[test]
    fn every_group_gets_an_entry_under_its_name() {
        let clients = clients(
            "[[group]]\nname = \"kids\"\nsources = \"all\"\n\
             [[group]]\nname = \"guests\"\nsources = \"all\"\n",
        );
        let rules = blocking("[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"guests\"]\n");
        let compiled = compile(root(), &rules, &clients).expect("one rule for one group");
        assert_eq!(compiled.len(), clients.groups().len());
        for group in clients.groups() {
            let held = compiled
                .get(&group.name)
                .unwrap_or_else(|| panic!("the group {} has no entry", group.name));
            let expected = usize::from(group.name.as_str() == "guests");
            assert_eq!(held.block.len(), expected, "group {}", group.name);
        }
    }

    /// A name the map holds gives that group's sets, and a name it does not gives two empty ones.
    ///
    /// The second case is a wiring error inside this server. It answers with the sets that block
    /// nothing rather than with the sets of another group, and the log line is what makes it
    /// visible. Review asked for both.
    #[test]
    fn a_group_the_map_does_not_hold_gets_empty_sets() {
        let rules = blocking("[[regex]]\npattern = \"^ads\\\\.\"\n");
        let compiled = compile(root(), &rules, &Checked::default()).expect("one rule");

        let held = of(&compiled, &default_group(), 7);
        assert_eq!(held.block.len(), 1);

        let absent = GroupName::new("kids").expect("a group name");
        let nothing = of(&compiled, &absent, 7);
        assert!(nothing.is_empty(), "a missing group read another group");
    }

    /// Two groups that take the same rules share one compiled set rather than two.
    ///
    /// The point of the memo. A rule with no `groups` is in every group, so sixty-four groups
    /// would otherwise build sixty-four copies of the same program while the write lock is held.
    #[test]
    fn groups_that_take_the_same_rules_share_one_set() {
        let clients = clients(
            "[[group]]\nname = \"kids\"\nsources = \"all\"\n\
             [[group]]\nname = \"guests\"\nsources = \"all\"\n",
        );
        let rules = blocking("[[regex]]\npattern = \"^ads\\\\.\"\n");
        let compiled = compile(root(), &rules, &clients).expect("one rule for every group");
        assert_eq!(compiled.len(), 3);
        let first = compiled
            .values()
            .next()
            .expect("there is at least one group");
        for held in compiled.values() {
            assert!(Arc::ptr_eq(&first.block, &held.block));
            assert!(Arc::ptr_eq(&first.allow, &held.allow));
        }
    }

    /// A group whose rules differ gets its own sets, or the memo would be wrong rather than fast.
    #[test]
    fn groups_that_take_different_rules_do_not_share() {
        let clients = clients("[[group]]\nname = \"kids\"\nsources = \"all\"\n");
        let rules = blocking("[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"kids\"]\n");
        let compiled = compile(root(), &rules, &clients).expect("one rule for one group");
        let kids = &compiled[&clients.groups()[0].name];
        let other = &compiled[&clients.groups()[1].name];
        assert!(!Arc::ptr_eq(&kids.block, &other.block));
        assert_eq!(
            compiled
                .values()
                .filter(|held| held.block.len() == 1)
                .count(),
            1
        );
    }

    /// The two halves of a group are separate sets, so the block stage cannot read an allow rule.
    #[test]
    fn the_two_halves_hold_their_own_rules() {
        let rules = blocking(
            "[[regex]]\npattern = \"^ads\\\\.\"\naction = \"block\"\n\n\
             [[regex]]\npattern = \"^news\\\\.\"\naction = \"allow\"\n",
        );
        let compiled = compile(root(), &rules, &Checked::default()).expect("two rules");
        let held = &compiled[&default_group()];
        assert_eq!(held.block.len(), 1);
        assert_eq!(held.allow.len(), 1);
    }

    /// The inverted rules of one group, up to the limit, are accepted.
    #[test]
    fn a_group_at_the_inverted_limit_is_accepted() {
        let each: Vec<(&str, bool, Option<&str>)> =
            (0..MAX_INVERTED).map(|_| ("block", true, None)).collect();
        assert!(compile(root(), &rules(&each), &Checked::default()).is_ok());
    }

    /// One inverted rule past the limit is refused, with the count and the limit in the message.
    #[test]
    fn a_group_past_the_inverted_limit_is_refused() {
        let each: Vec<(&str, bool, Option<&str>)> = (0..MAX_INVERTED + 1)
            .map(|_| ("block", true, None))
            .collect();
        let error = compile(root(), &rules(&each), &Checked::default())
            .expect_err("one rule past the limit");
        assert_eq!(error.setting.as_deref(), Some("regex"));
        assert_eq!(error.file, root().join(crate::blocking::FILE));
        let said = error.to_string();
        assert!(said.contains(&(MAX_INVERTED + 1).to_string()), "{said}");
        assert!(said.contains(&MAX_INVERTED.to_string()), "{said}");
        assert!(said.contains("default"), "{said}");
    }

    /// The two halves of a group count together, because a query reads both.
    ///
    /// Five allow rules and four block rules are nine for the group, and neither half is over the
    /// limit on its own. A check per set would pass this.
    #[test]
    fn the_inverted_rules_of_both_halves_count_together() {
        let mut each: Vec<(&str, bool, Option<&str>)> =
            (0..5).map(|_| ("allow", true, None)).collect();
        each.extend((0..4).map(|_| ("block", true, None)));
        let error =
            compile(root(), &rules(&each), &Checked::default()).expect_err("nine for the group");
        let said = error.to_string();
        assert!(said.contains('9'), "{said}");
    }

    /// The count is per group, so a rule another group names does not count against this one.
    #[test]
    fn inverted_rules_are_counted_per_group() {
        let clients = clients("[[group]]\nname = \"kids\"\nsources = \"all\"\n");
        let mut each: Vec<(&str, bool, Option<&str>)> = (0..MAX_INVERTED)
            .map(|_| ("block", true, Some("kids")))
            .collect();
        each.extend((0..MAX_INVERTED).map(|_| ("block", true, Some("default"))));
        // Sixteen inverted rules in the file, eight for each group, which is the limit for each.
        assert!(compile(root(), &rules(&each), &clients).is_ok());
    }

    /// A rule that is not inverted costs one entry in a set rather than a match of its own, so the
    /// inverted limit says nothing about it.
    #[test]
    fn rules_that_are_not_inverted_are_not_counted() {
        let each: Vec<(&str, bool, Option<&str>)> = (0..MAX_INVERTED * 3)
            .map(|_| ("block", false, None))
            .collect();
        assert!(compile(root(), &rules(&each), &Checked::default()).is_ok());
    }

    /// A group whose patterns together build a program the engine calls too large is refused.
    ///
    /// Each pattern here is legal on its own, and the limit is on the set. So this refusal is one
    /// no single-rule check can reach, which is why it lives with the compile.
    ///
    /// The message is the proof. `BlocklistError::PatternSet` is returned only after the set
    /// builder has taken each of these patterns alone and accepted it, so its text is what says
    /// the size of the set stopped this rather than one pattern in it. Asking a `Regex` here
    /// instead would read a program that is not the set's. Review found that.
    #[test]
    fn a_group_whose_set_is_too_large_is_refused() {
        let mut text = String::new();
        for at in 0..200 {
            text.push_str(&format!(
                "[[regex]]\npattern = \"^a{{1000}}b{at}$\"\naction = \"block\"\n"
            ));
        }
        let rules = blocking(&text);
        let count = rules.patterns().len();
        let error =
            compile(root(), &rules, &Checked::default()).expect_err("the set is over the limit");
        assert_eq!(error.setting.as_deref(), Some("regex"));
        let said = error.to_string();
        assert!(
            said.contains(&format!("these {count} patterns build a program over the")),
            "{said}"
        );
        assert!(said.contains("block half"), "{said}");
        assert!(said.contains("default"), "{said}");
    }
}
