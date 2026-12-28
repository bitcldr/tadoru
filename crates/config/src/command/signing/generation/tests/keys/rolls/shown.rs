//! What the page of the signing says of the rollover of a zone.

use state::GoalChoice;

use super::named::MODES;
use super::*;
use crate::command::{RolloverShown, SigningShown, StageShown};

impl Server {
    pub(super) fn page(&self) -> SigningShown {
        let signing = self.manager.zones().signing();
        let clock = tadoru_core::Clock::Synchronized;
        signing.shown(&id(), clock, None).unwrap()
    }

    fn rollover(&self) -> RolloverShown {
        self.page().rollover.unwrap()
    }

    /// The mark of the step as a look has it, which a person sends back.
    fn step_mark(&self) -> Option<String> {
        Some(self.read_with_no_names().step_mark())
    }
}

/// Each stage of a rollover of a ZSK, with the goal and the words that fit. The mark is the one that a word
/// has to name. A choice changes the goal and the mark at once, with no look in between.
/// Breaks: no goal of a ZSK is none. A person can choose once the new key signs. The mark is of the key file
/// alone.
#[test]
fn the_page_shows_the_rollover_of_a_zsk() {
    let zone = Zoned::split();
    let server = zone.start();
    server.ripen(&zone.file(), 90);
    let page = server.page();
    assert_eq!(page.rollover, None);
    assert_eq!(page.key_file_mark(), Some(server.key_mark()));
    server.begin().unwrap();
    let published = RolloverShown {
        seen: server.step_mark(),
        role: KeyRole::Zsk,
        stage: StageShown::Published,
        goal: Some(GoalChoice::Finish),
        can_finish: true,
        can_cancel: true,
    };
    assert_eq!(server.rollover(), published);
    server.choose(GoalChoice::Cancel);
    let canceled = RolloverShown {
        seen: server.step_mark(),
        goal: Some(GoalChoice::Cancel),
        ..published.clone()
    };
    assert_ne!(canceled.seen, published.seen);
    assert_eq!(server.rollover(), canceled);
    server.choose(GoalChoice::Finish);
    server.step(&server.whole_look(&zone.file())).unwrap();
    let replaced = RolloverShown {
        seen: server.step_mark(),
        stage: StageShown::Replaced,
        can_finish: false,
        can_cancel: false,
        ..published
    };
    assert_eq!(server.rollover(), replaced);
    server.step(&server.look(&zone.file())).unwrap();
    assert_eq!(server.page().rollover, None);
}

/// A rollover of the key that the parent names has no goal after a restore, so a person has to choose. A held
/// zone takes no word.
/// Breaks: no goal is the one to finish. A hold is not asked.
#[test]
fn the_page_shows_the_rollover_of_the_key_that_the_parent_names() {
    for mode in MODES {
        let case = format!("{mode:?}");
        let (zone, server) = Zoned::doubled(mode, GoalChoice::Cancel);
        let role = match mode {
            KeyMode::Csk => KeyRole::Csk,
            KeyMode::KskZsk => KeyRole::Ksk,
        };
        let canceled = RolloverShown {
            seen: server.step_mark(),
            role,
            stage: StageShown::Doubled,
            goal: Some(GoalChoice::Cancel),
            can_finish: true,
            can_cancel: true,
        };
        assert_eq!(server.rollover(), canceled, "{case}");
        zone.disk.outside("DELETE FROM signing_rollovers");
        let no_goal = RolloverShown {
            seen: server.step_mark(),
            goal: None,
            ..canceled
        };
        assert_eq!(server.rollover(), no_goal, "{case}");
        drop(server);
        hold(&zone.disk.dir, APEX);
        let server = zone.start();
        let held = server.rollover();
        let stands = (held.role, held.stage, held.goal);
        assert_eq!(stands, (role, StageShown::Doubled, None), "{case}");
        assert!(!held.can_finish && !held.can_cancel, "{case}");
    }
}
