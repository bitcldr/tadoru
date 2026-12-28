//! Each allowed case has a refused twin: no right, a right on another thing, or a level too low.

use super::*;

const WORDS: [Word; 3] = [Word::Role, Word::Proof, Word::ProofByPhone];

fn apex(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn section(section: Section, level: Level) -> Touched {
    Touched::Section(section, level)
}

/// The letters of the levels that `rights` allows on `section`: `v`, `m` and `d`.
fn letters(rights: &Rights, on: Section) -> String {
    [
        (Level::View, 'v'),
        (Level::Modify, 'm'),
        (Level::Delete, 'd'),
    ]
    .into_iter()
    .filter(|(level, _)| rights.allows(&section(on, *level)))
    .map(|(_, letter)| letter)
    .collect()
}

/// The whole table: each section, and what no right, a viewer, an operator and an admin can do on
/// it. Written out by hand, so a power that moves shows here. The pairs that no section has, such as
/// `delete` on the cache, stand in no column.
/// Break: give the viewer the logs, or every section all three levels.
#[test]
fn the_roles_have_the_rights_of_the_table() {
    let table = [
        (Section::Zones, "", "v", "vmd"),
        (Section::Blocking, "", "v", "vm"),
        (Section::Clients, "", "v", "vm"),
        (Section::Resolver, "", "v", "vm"),
        (Section::Node, "", "v", "vm"),
        (Section::Cache, "", "v", "vm"),
        (Section::Queries, "", "v", "vd"),
        (Section::Logs, "", "", "v"),
        (Section::DnsClient, "", "", "m"),
        (Section::History, "", "v", "vm"),
    ];
    assert_eq!(table.map(|row| row.0).as_slice(), Section::ALL);
    for (on, limited, viewer, operator) in table {
        assert_eq!(letters(&Rights::default(), on), limited, "{on:?}");
        assert_eq!(
            letters(&Rights::of_role(Role::Limited), on),
            limited,
            "{on:?}"
        );
        assert_eq!(
            letters(&Rights::of_role(Role::Viewer), on),
            viewer,
            "{on:?}"
        );
        for role in [Role::Operator, Role::Admin] {
            assert_eq!(letters(&Rights::of_role(role), on), operator, "{on:?}");
        }
    }
}

/// Only the role `admin` gives the settings of an admin. Each other role gives none of them, and so
/// does every right at once. The rights alone never open a setting that asks for a proof. Break:
/// take the highest level on each section for an admin, or forget the proof.
#[test]
fn only_the_role_admin_gives_what_no_right_gives() {
    let mut every = Rights::of_role(Role::Operator);
    every.add(&Rights::on_zone(apex("home.lan"), Level::Delete));
    for needs in WORDS {
        let touched = Touched::AdminOnly { needs };
        let alone = needs == Word::Role;
        assert_eq!(Rights::of_role(Role::Admin).allows(&touched), alone);
        for rights in [
            Rights::of_role(Role::Limited),
            Rights::of_role(Role::Viewer),
            Rights::of_role(Role::Operator),
            every.clone(),
        ] {
            assert!(!rights.allows(&touched), "{rights:?}");
        }
    }
}

/// A right on one section holds the levels before its own, and says nothing about another section.
/// A level that the section does not have makes no right. Break: compare for the same level.
#[test]
fn a_right_on_a_section_holds_the_levels_before_it() {
    for on in Section::ALL.iter().copied() {
        for level in Level::ALL.iter().copied() {
            let Some(rights) = Rights::on_section(on, level) else {
                assert!(!on.levels().contains(&level), "{on:?} {level:?}");
                continue;
            };
            assert!(on.levels().contains(&level), "{on:?} {level:?}");
            for other in Section::ALL.iter().copied() {
                for asked in Level::ALL.iter().copied() {
                    let wanted = other == on && asked <= level && on.levels().contains(&asked);
                    assert_eq!(
                        rights.allows(&section(other, asked)),
                        wanted,
                        "{on:?} {level:?} asked for {other:?} {asked:?}"
                    );
                }
            }
            assert_eq!(
                rights.allows(&Touched::Zone(apex("home.lan"), Level::View)),
                on == Section::Zones,
                "{on:?} {level:?}"
            );
        }
    }
}

/// A right on an apex is a right on that zone alone: not on a name below it, above it or beside
/// it, not on the section, and not for a higher level. Its case has no meaning.
/// Break: take a name below the apex for the zone.
#[test]
fn a_right_on_a_zone_is_for_its_apex_alone() {
    for held in Level::ALL.iter().copied() {
        let rights = Rights::on_zone(apex("home.lan"), held);
        for asked in Level::ALL.iter().copied() {
            for name in ["home.lan", "HOME.Lan."] {
                assert_eq!(
                    rights.allows(&Touched::Zone(apex(name), asked)),
                    asked <= held,
                    "{held:?} asked for {name} {asked:?}"
                );
            }
            for name in ["sub.home.lan", "lan", ".", "home.lan.net", "xhome.lan"] {
                assert!(
                    !rights.allows(&Touched::Zone(apex(name), asked)),
                    "{held:?} asked for {name} {asked:?}"
                );
            }
            assert!(!rights.allows(&section(Section::Zones, asked)));
        }
    }
}

/// The sum holds what either set holds and nothing more, in each order, and a set added to itself
/// is the same set. Of two rights on one thing, the higher level stays, also where a name has
/// another case. Break: let the later one win.
#[test]
fn rights_add_up_and_their_order_has_no_meaning() {
    let one = {
        let mut rights = Rights::on_section(Section::Cache, Level::Modify).unwrap();
        rights.add(&Rights::on_zone(apex("home.lan"), Level::Delete));
        rights.add(&Rights::on_section(Section::Blocking, Level::View).unwrap());
        rights
    };
    let other = {
        let mut rights = Rights::on_section(Section::Cache, Level::View).unwrap();
        rights.add(&Rights::on_zone(apex("Home.LAN"), Level::View));
        rights.add(&Rights::on_zone(apex("lab.lan"), Level::Modify));
        rights
    };
    let (mut sum, mut turned) = (one.clone(), other.clone());
    sum.add(&other);
    turned.add(&one);
    assert_eq!(sum, turned);
    assert_eq!(sum.zones.len(), 2, "one key for each zone");

    let zones = ["home.lan", "lab.lan", "else.lan"];
    let asked = Section::ALL
        .iter()
        .flat_map(|on| Level::ALL.iter().map(|level| section(*on, *level)))
        .chain(zones.iter().flat_map(|name| {
            Level::ALL
                .iter()
                .map(|level| Touched::Zone(apex(name), *level))
        }))
        .chain(WORDS.map(|needs| Touched::AdminOnly { needs }));
    for touched in asked {
        assert_eq!(
            sum.allows(&touched),
            one.allows(&touched) || other.allows(&touched),
            "{touched:?}"
        );
    }
    let mut twice = sum.clone();
    twice.add(&sum);
    assert_eq!(twice, sum);

    let mut admin = Rights::default();
    admin.add(&Rights::of_role(Role::Admin));
    assert_eq!(admin, Rights::of_role(Role::Admin));
}

/// The order of the keys agrees with the equality of names. Break: order by the bytes as written.
#[test]
fn two_spellings_of_a_name_are_one_key() {
    let names = ["home.lan", "HOME.lan", "home.LAN.", "lab.lan", "lan", "."];
    for one in names {
        for other in names {
            let (one, other) = (Apex(apex(one)), Apex(apex(other)));
            assert_eq!(one == other, one.cmp(&other).is_eq(), "{one:?} {other:?}");
        }
    }
}

/// An admin needs a word that is as strong as the setting asks. A stronger word opens what a weaker one
/// opens, and no word stands for the role. The table is written out by hand. Break: let the proof stand for
/// the role, take each proof for one by the phone, or ask for the same word.
#[test]
fn an_account_needs_the_right_and_a_word_that_is_strong_enough() {
    let opens = [
        (Word::Role, [true, false, false]),
        (Word::Proof, [true, true, false]),
        (Word::ProofByPhone, [true, true, true]),
    ];
    for role in [Role::Admin, Role::Operator, Role::Viewer, Role::Limited] {
        for (word, wanted) in opens {
            let account = Authority::Account {
                rights: Rights::of_role(role),
                word,
                read: std::time::Instant::now(),
            };
            for (needs, opened) in WORDS.into_iter().zip(wanted) {
                assert_eq!(
                    account.allows(&Touched::AdminOnly { needs }),
                    opened && role == Role::Admin,
                    "{role:?} with {word:?} for {needs:?}"
                );
            }
        }
    }
    let viewer = Authority::Account {
        rights: Rights::of_role(Role::Viewer),
        word: Word::Proof,
        read: std::time::Instant::now(),
    };
    assert!(viewer.allows(&section(Section::Zones, Level::View)));
    assert!(!viewer.allows(&section(Section::Zones, Level::Modify)));
    assert!(!viewer.allows(&Touched::Zone(apex("home.lan"), Level::Modify)));
}

/// An account whose one right is on a zone changes that zone, with no proof, and nothing beside it.
/// Break: ask for the right on the section alone.
#[test]
fn an_account_with_one_zone_changes_that_zone_alone() {
    let account = Authority::Account {
        rights: Rights::on_zone(apex("home.lan"), Level::Modify),
        word: Word::Role,
        read: std::time::Instant::now(),
    };
    for level in [Level::View, Level::Modify] {
        assert!(account.allows(&Touched::Zone(apex("home.lan"), level)));
    }
    for touched in [
        Touched::Zone(apex("home.lan"), Level::Delete),
        Touched::Zone(apex("lab.lan"), Level::View),
        Touched::Zone(apex("lab.lan"), Level::Modify),
        section(Section::Zones, Level::View),
        section(Section::Zones, Level::Modify),
        Touched::AdminOnly { needs: Word::Role },
    ] {
        assert!(!account.allows(&touched), "{touched:?}");
    }
}

/// The word of the kernel has the rights of an operator, and beside them the settings of an admin
/// with no proof. An account with the rights of an operator does not have those. No word gives a
/// level that a section does not have. Break: judge the socket as an operator.
#[test]
fn the_socket_and_the_server_have_their_own_rules() {
    let operator = Authority::Account {
        rights: Rights::of_role(Role::Operator),
        word: Word::Proof,
        read: std::time::Instant::now(),
    };
    for on in Section::ALL.iter().copied() {
        for level in Level::ALL.iter().copied() {
            let touched = section(on, level);
            let there = on.levels().contains(&level);
            for word in [&operator, &Authority::Socket, &Authority::Server] {
                assert_eq!(word.allows(&touched), there, "{word:?} {touched:?}");
            }
        }
    }
    for needs in WORDS {
        let touched = Touched::AdminOnly { needs };
        assert!(Authority::Socket.allows(&touched));
        assert!(Authority::Server.allows(&touched));
        assert!(!operator.allows(&touched));
    }
    for level in Level::ALL.iter().copied() {
        let touched = Touched::Zone(apex("home.lan"), level);
        assert!(Authority::Socket.allows(&touched));
        assert!(Authority::Server.allows(&touched));
    }
}

/// The words of the store and of a request, by hand, each way. A word that this build does not know
/// is refused. Break: swap two labels.
#[test]
fn each_label_is_its_word_and_an_unknown_one_is_refused() {
    let sections = [
        (Section::Zones, "zones"),
        (Section::Blocking, "blocking"),
        (Section::Clients, "clients"),
        (Section::Resolver, "resolver"),
        (Section::Node, "node"),
        (Section::Cache, "cache"),
        (Section::Queries, "queries"),
        (Section::Logs, "logs"),
        (Section::DnsClient, "dns_client"),
        (Section::History, "history"),
    ];
    assert_eq!(sections.map(|(on, _)| on).as_slice(), Section::ALL);
    for (on, word) in sections {
        assert_eq!(on.label(), word);
        assert_eq!(Section::from_label(word), Some(on));
    }
    let levels = [
        (Level::View, "view"),
        (Level::Modify, "modify"),
        (Level::Delete, "delete"),
    ];
    assert_eq!(levels.map(|(level, _)| level).as_slice(), Level::ALL);
    for (level, word) in levels {
        assert_eq!(level.label(), word);
        assert_eq!(Level::from_label(word), Some(level));
    }
    for word in ["", "Zones", "zone", "dns-client", "admin", "*"] {
        assert_eq!(Section::from_label(word), None, "{word:?}");
    }
    for word in ["", "View", "write", "none", "*"] {
        assert_eq!(Level::from_label(word), None, "{word:?}");
    }
}

/// The rights of an account hold for less than the limit after their read. The two other words get no
/// older. Break: take the limit itself for in time, or judge the socket by a time.
#[test]
fn the_rights_of_an_account_get_too_old() {
    use std::time::{Duration, Instant};
    let (read, limit) = (Instant::now(), Duration::from_secs(20));
    let account = Authority::Account {
        rights: Rights::of_role(Role::Admin),
        word: Word::Proof,
        read,
    };
    let step = Duration::from_nanos(1);
    for (after, past) in [
        (Duration::ZERO, false),
        (limit - step, false),
        (limit, true),
        (limit + step, true),
    ] {
        assert_eq!(account.is_past(limit, read + after), past, "{after:?}");
        assert!(!Authority::Socket.is_past(limit, read + after));
        assert!(!Authority::Server.is_past(limit, read + after));
    }
    // A moment before the read is no age.
    assert!(!account.is_past(limit, read.checked_sub(step).unwrap()));
}
