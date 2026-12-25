//! The compiled pattern rules of a revision: one program, and one pair of rule lists per group.
//!
//! This is where `[[regex]]` text becomes what a query reads. It needs two files in front
//! of it, because `blocking.toml` holds the rules and `clients.toml` declares the groups a
//! rule names. It runs after `cross_file`, so a rule with a typo in `groups` hears about the
//! typo rather than about a group nobody declared.
//!
//! It runs where a revision is validated, and nowhere else. A compile can fail, and the commit
//! path cannot (`command::Committed` returns nothing), so a revision that reaches the query
//! path carries a program that is built already. That is also why the result is a value rather
//! than a check: validating is building what the server will run (`command::validate`).
//!
//! One of the limits of the patterns lands here: the size of the revision's compiled program. Every
//! pattern of the revision goes into one program, and the engine refuses to build past a size, so
//! this is the only place that number can be held.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use blocklist::{Action, GroupPatterns, RegexRule};
use tadoru_core::GroupName;

use crate::blocking::Blocking;
use crate::clients::Checked;
use crate::error::ConfigError;

/// Compile the pattern rules of one revision, one pair of rule lists per group.
///
/// The config root is the argument rather than one file, so a refusal names the file to edit.
/// Every refusal here names `blocking.toml`, because that is where a rule is written.
///
/// The program comes first, out of every rule of the file, and the groups then read positions out
/// of it. One program per revision rather than one per group and action: the engine bounds the
/// program it builds, so a program per group left the revision unbounded. It also means
/// a pattern of the file is compiled once, whatever the number of groups that take it.
///
/// One entry per group, keyed by the group's name. The name rather than the group's position in
/// the list, because a position is right only while both lists are read together, and a caller
/// that holds this beside a group list of another revision would read one group's rules as
/// another's. Review asked for a key that cannot slip.
///
/// An `Arc` per list, so two groups that take the same rules hold the same list, and every group
/// holds the same program.
pub fn compile(
    root: &Path,
    blocking: &Blocking,
    clients: &Checked,
) -> Result<BTreeMap<GroupName, GroupPatterns>, ConfigError> {
    let file = root.join(crate::blocking::FILE);
    let rules = blocking.patterns();
    let programs = program(&file, blocking)?;
    let mut shared: HashMap<Key, Arc<blocklist::Patterns>> = HashMap::new();
    let mut per_group = BTreeMap::new();

    for group in clients.groups() {
        let mut half = |action: Action| -> Result<Arc<blocklist::Patterns>, ConfigError> {
            let key = Key::of(rules, action, &group.name);
            if let Some(held) = shared.get(&key) {
                return Ok(Arc::clone(held));
            }
            let taken =
                blocklist::Patterns::of(rules.iter().cloned(), action, &group.name, &programs)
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
            let held = Arc::new(taken);
            shared.insert(key, Arc::clone(&held));
            Ok(held)
        };

        let held = GroupPatterns::new(
            Arc::clone(&programs),
            half(Action::Allow)?,
            half(Action::Block)?,
        )
        // The rules and the program come from the same file here, so this refusal is a defect in
        // this function rather than something an operator wrote. It still reads as a refusal of
        // the file, because that is the only channel a validate has.
        .map_err(|error| {
            ConfigError::invalid(
                &file,
                "regex",
                format!("{error}. That is the group {}", group.name),
            )
        })?;
        per_group.insert(group.name.clone(), held);
    }

    Ok(per_group)
}

/// The one program of a revision, out of every pattern rule of `blocking.toml`.
///
/// Every rule of the file, rather than the rules of the groups. A rule that names a group
/// `clients.toml` declares is the only kind that reaches [`compile`], because `cross_file` refuses
/// the others, so the two are the same list. Building from the file keeps the program one program
/// even where a group list is empty.
///
/// Separate from [`compile`], because one file is enough to build it and `check_file` holds one
/// file. That is what lets `tadoru config validate blocking.toml` give the answer the write path
/// gives. The earlier version built the program only where both files were in hand, so the
/// command accepted a revision the commit then refused. Review found that.
///
/// `file` is the path a refusal names, which is the `blocking.toml` the rules were read from.
pub fn program(file: &Path, blocking: &Blocking) -> Result<Arc<blocklist::Programs>, ConfigError> {
    let rules = blocking.patterns();
    let programs = blocklist::Programs::compile(rules.iter().map(|rule| rule.pattern.as_str()))
        .map_err(|error| ConfigError::invalid(file, "regex", format!("{error}")).from_its_file())?;
    Ok(Arc::new(programs))
}

/// The pattern rules of one group, and empty ones where this revision has none.
///
/// [`compile`] writes one entry per group of the same revision, so an absent name is a wiring
/// error inside this server rather than a configuration somebody wrote. An empty pair is the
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
    revision: tadoru_core::Revision,
) -> GroupPatterns {
    match patterns.get(group) {
        Some(held) => held.clone(),
        None => {
            tracing::error!(target: "config::patterns",
                revision = revision.value(),
                group = group.as_str(),
                "this revision compiled no pattern rules for this group, so it tests none"
            );
            GroupPatterns::default()
        }
    }
}

/// What makes two groups hold the same rule list.
///
/// The action and the rules the filter takes, by their `order` values. `Patterns::of` reads
/// the group name only to filter, so two groups whose taken rules are the same list produce the
/// same list. A revision whose rules name no group hits this for every group after the first.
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
    use tadoru_core::Revision;

    fn root() -> &'static Path {
        Path::new("/etc/tadoru")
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
        assert!(held.block().is_empty());
        assert!(held.allow().is_empty());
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
            assert_eq!(held.block().len(), expected, "group {}", group.name);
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

        let held = of(&compiled, &default_group(), Revision::new(7));
        assert_eq!(held.block().len(), 1);

        let absent = GroupName::new("kids").expect("a group name");
        let nothing = of(&compiled, &absent, Revision::new(7));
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
            assert!(Arc::ptr_eq(first.block(), held.block()));
            assert!(Arc::ptr_eq(first.allow(), held.allow()));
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
        assert!(!Arc::ptr_eq(kids.block(), other.block()));
        assert_eq!(
            compiled
                .values()
                .filter(|held| held.block().len() == 1)
                .count(),
            1
        );
    }

    /// The two halves of a group hold their own rules, so the block stage cannot read an allow rule.
    ///
    /// The pattern of the rule in each half, rather than the count in it. Two halves of one rule
    /// each have the same lengths after a swap, which review found this test passing.
    #[test]
    fn the_two_halves_hold_their_own_rules() {
        let rules = blocking(
            "[[regex]]\npattern = \"^ads\\\\.\"\naction = \"block\"\n\n\
             [[regex]]\npattern = \"^news\\\\.\"\naction = \"allow\"\n",
        );
        let compiled = compile(root(), &rules, &Checked::default()).expect("two rules");
        let held = &compiled[&default_group()];
        let text = |name: &str| {
            let held = blocklist::Name::new(name.as_bytes()).expect("a name");
            blocklist::escaped_text_of(held.encoded())
        };

        let blocked = held.search(&text("ads.example.com"));
        let matched = blocked
            .block(blocklist::RecordType::A)
            .expect("the block rule");
        assert_eq!(matched.pattern, r"^ads\.");
        assert!(blocked.allow(blocklist::RecordType::A).is_none());

        let allowed = held.search(&text("news.example.com"));
        let matched = allowed
            .allow(blocklist::RecordType::A)
            .expect("the allow rule");
        assert_eq!(matched.pattern, r"^news\.");
        assert!(allowed.block(blocklist::RecordType::A).is_none());
    }

    /// A group holds as many inverted rules as it holds rules, with no limit of its own.
    ///
    /// An inverted rule reads one boolean of the search, the same as any other rule, so
    /// there is nothing about it to bound separately. The earlier design matched each
    /// inverted rule with a program of its own and allowed eight per group.
    #[test]
    fn a_group_holds_as_many_inverted_rules_as_it_holds_rules() {
        let mut each: Vec<(&str, bool, Option<&str>)> =
            (0..40).map(|_| ("allow", true, None)).collect();
        each.extend((0..40).map(|_| ("block", true, None)));
        let compiled = compile(root(), &rules(&each), &Checked::default()).expect("eighty rules");
        let held = &compiled[&default_group()];
        assert_eq!(held.allow().len(), 40);
        assert_eq!(held.block().len(), 40);
    }

    /// Every group of a revision reads the same program, and that program holds every pattern.
    ///
    /// The engine bounds one program, so one program per revision is what makes the bound a bound
    /// on the revision.
    #[test]
    fn every_group_reads_the_one_program() {
        let clients = clients("[[group]]\nname = \"kids\"\nsources = \"all\"\n");
        let rules = blocking(
            "[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"kids\"]\n\n\
             [[regex]]\npattern = \"^news\\\\.\"\ngroups = [\"default\"]\n",
        );
        let compiled = compile(root(), &rules, &clients).expect("one rule for each group");
        let first = compiled.values().next().expect("at least one group");
        assert_eq!(first.programs().len(), 2, "the program holds both patterns");
        for held in compiled.values() {
            assert!(
                Arc::ptr_eq(first.programs(), held.programs()),
                "a group built a program of its own"
            );
        }
    }

    /// A revision whose patterns together build a program the engine calls too large is refused.
    ///
    /// Each pattern here is legal on its own, and the limit is on the program. So this refusal is
    /// one no single-rule check can reach, which is why it lives with the compile.
    ///
    /// The message is the proof. `BlocklistError::PatternSet` is returned only after the builder
    /// has taken each of these patterns alone and accepted it, so its text is what says the size
    /// of the program stopped this rather than one pattern in it. Asking a `Regex` here instead
    /// would read a program that is not the set's. Review found that.
    ///
    /// Two hundred patterns is `blocklist::pattern::MAX_PATTERNS`, and four thousand `a`
    /// characters each takes the program past `blocklist::pattern::REVISION_BYTES`. A thousand fit,
    /// the revision-wide limit is larger than the per-set limit it replaced.
    #[test]
    fn a_revision_whose_program_is_too_large_is_refused() {
        let mut text = String::new();
        for at in 0..200 {
            text.push_str(&format!(
                "[[regex]]\npattern = \"^a{{4000}}b{at}$\"\naction = \"block\"\n"
            ));
        }
        let rules = blocking(&text);
        let count = rules.patterns().len();
        let error =
            compile(root(), &rules, &Checked::default()).expect_err("over the revision limit");
        assert_eq!(error.setting.as_deref(), Some("regex"));
        assert_eq!(error.file, root().join(crate::blocking::FILE));
        let said = error.to_string();
        assert!(
            said.contains(&format!("these {count} patterns build a program over the")),
            "{said}"
        );
    }
}
