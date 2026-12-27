//! The commands that a text of this server names, and the way out of a stop of the serial witness at
//! the apex of a signed zone.
//!
//! The serial of the source of a signed zone says nothing of the serial that the server serves. So no
//! `accept` takes it, and no head of a journal bounds a raise. The way out counts from the row alone,
//! and it gives no number where no row says one.

use std::fmt::Display;
use std::path::Path;

use dns_proto::{Name, Serial};
use state::WitnessRow;
use zone::{RowState, Witnessed, ZoneId};
use zone_store::signed_zones::{Which, read_header};

use super::command::raise_room;
use super::{witnessed, witnessed_of};
use crate::command::signing::guard::{Candidate, Protected};

/// How far past the row a raise goes with no answer of a secondary: an estimate of what the server
/// served after the last row that is known.
const PAST_THE_ROW: u32 = 10_000;

/// A command that a text of this server names. Its `Display` is the one place that writes such a
/// command with an argument, so each argument passes [`quoted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrintedCommand<'a> {
    /// With no `serial`, a place for it, which the person fills in. `max_expire` gives the place for
    /// the largest EXPIRE, which the command needs where no zone states one ([`needs_max_expire`]).
    Raise {
        apex: &'a str,
        serial: Option<Serial>,
        max_expire: bool,
    },
    Reset {
        apex: &'a str,
    },
    Thaw {
        zone: &'a ZoneId,
        bump: bool,
    },
    /// Make the journal again, empty, with no freeze.
    Remake {
        zone: &'a ZoneId,
    },
    /// With a place for the ID of the zone and for the key file, which the person fills in.
    Import,
    /// A new key for a held name, with a place for the ID of the zone.
    NewKey,
    Serve {
        apex: &'a str,
    },
    Leave {
        apex: &'a str,
    },
    /// A file that came to `to` since then stays.
    Move {
        from: &'a str,
        to: &'a str,
    },
}

impl<'a> PrintedCommand<'a> {
    /// The raise of a zone whose EXPIRE is known, with a place for the serial.
    pub(super) fn raise(apex: &'a str) -> Self {
        Self::Raise {
            apex,
            serial: None,
            max_expire: false,
        }
    }
}

impl Display for PrintedCommand<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The command line takes an argument with a dash in front for an option.
        let name = |apex: &str| match apex.strip_prefix('-') {
            Some(rest) => quoted(&format!("\\045{rest}")),
            None => quoted(apex),
        };
        match self {
            Self::Raise {
                apex,
                serial,
                max_expire,
            } => {
                let serial = serial.map_or_else(|| String::from("<serial>"), |to| to.to_string());
                write!(out, "tadoru zone witness raise {} {serial}", name(apex))?;
                match max_expire {
                    true => out.write_str(" --max-expire <seconds>"),
                    false => Ok(()),
                }
            }
            Self::Reset { apex } => write!(out, "tadoru zone witness reset {}", name(apex)),
            Self::Thaw { zone, bump } => {
                let bump = if *bump { " --serial-bump" } else { "" };
                write!(out, "tadoru zone thaw{bump} {}", zone_argument(zone))
            }
            Self::Remake { zone } => {
                write!(out, "tadoru zone journal remake {}", zone_argument(zone))
            }
            Self::Import => out.write_str("tadoru zone signing import <zone> --key-file <file>"),
            Self::NewKey => out.write_str("tadoru zone signing on <zone> --new-key"),
            Self::Serve { apex } => {
                write!(out, "tadoru zone signing override {} --serve", name(apex))
            }
            Self::Leave { apex } => {
                write!(out, "tadoru zone signing override {} --leave", name(apex))
            }
            Self::Move { from, to } => write!(out, "mv -n -- {} {}", quoted(from), quoted(to)),
        }
    }
}

/// The ID of `zone` as the last argument of a command, after its flags.
pub(in crate::command) fn zone_argument(zone: &ZoneId) -> String {
    // The command line takes an argument with a dash in front for an option.
    let dash = match zone.as_str().starts_with('-') {
        true => "-- ",
        false => "",
    };
    format!("{dash}{}", quoted(zone.as_str()))
}

/// The way out of a stopped zone whose journal ends in a freeze that no cut keeps, as after a
/// restore over it. The cut, the remake and the thaw all refuse that journal, so it has to leave its
/// place first. The freeze goes with it, so an edit of the files that waited for the thaw is taken in
/// at the next start. The renamed file can hold the only copy of updates. Whole sentences, with no
/// full stop after the last one.
pub fn journal_aside(id: &ZoneId) -> String {
    let zone = zone_argument(id);
    format!(
        "With the server stopped, give `zones/{id}/updates.jnl` in the state root another name, \
         and keep that file, because it can hold updates that no other file holds. Finish or undo \
         each edit of the files of the zone that waits, because the next start takes it in. Run \
         `{}`. If it says that the freeze state is not certain, run `tadoru zone journal \
         settle-freeze --not-frozen {zone}`. If no restore ran over the zone and you still need the \
         freeze, run `tadoru zone journal settle-freeze --frozen-at <serial> {zone}` in its place, \
         with the serial of the files. Then start the server, which serves the files of the zone",
        PrintedCommand::Remake { zone: id },
    )
}

/// `text` as one argument for a shell, which takes it as it is.
fn quoted(text: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._/".contains(&byte);
    match !text.is_empty() && text.bytes().all(plain) {
        true => String::from(text),
        false => format!("'{}'", text.replace('\'', r"'\''")),
    }
}

/// What the serial witness says at the apex of a signed zone. In each case but the first, the zone
/// answers nothing before a command of the witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldRow {
    Serves,
    /// The row came from an archive. A raise takes a serial from `lowest`, one past the row, to
    /// `highest`.
    Fenced {
        lowest: Serial,
        highest: Serial,
    },
    /// The history was lost, and the apex has no row. `wrote` is what [`wrote`] found.
    Missing {
        wrote: [Option<Serial>; 2],
    },
    /// The history of the apex has no serial left for a raise.
    Ended,
}

impl HeldRow {
    /// By the row of the apex. `ended` says that the row is past its bound or has the mark of a spent
    /// history, and `lost` that the store lost its history. The order is that of the stops. A fenced
    /// row that no raise can pass needs the reset, as the raise itself says.
    pub(super) fn of(row: Option<&Witnessed>, ended: bool, lost: bool) -> Self {
        match row {
            _ if ended => Self::Ended,
            Some(row) if row.state() == RowState::Fenced => {
                match raise_room(row.first(), row.serial(), None) {
                    Some((lowest, highest)) => Self::Fenced { lowest, highest },
                    None => Self::Ended,
                }
            }
            None if lost => Self::Missing {
                wrote: [None, None],
            },
            Some(_) | None => Self::Serves,
        }
    }

    /// [`Self::Missing`] with what this node wrote of the zone, and each other case as it is.
    pub(super) fn with_wrote(self, state_root: &Path, zone: &ZoneId, apex: &Name<'_>) -> Self {
        match self {
            Self::Missing { .. } => Self::Missing {
                wrote: wrote(state_root, zone, apex),
            },
            row => row,
        }
    }

    /// The command of the witness that comes next, with the server stopped, and what the person has to
    /// know for it. It goes on after "run". `max_expire` is the answer of [`needs_max_expire`].
    pub(super) fn step(self, apex: &str, max_expire: bool) -> Option<String> {
        let raise = |serial| PrintedCommand::Raise {
            apex,
            serial,
            max_expire,
        };
        let reset = PrintedCommand::Reset { apex };
        let mut step = match self {
            Self::Serves => return None,
            Self::Ended => {
                return Some(format!(
                    "run `{reset}`, because its history has no serial left for a raise. The zone \
                     then serves the serial after the last one of the witness. If a secondary holds \
                     a serial that this one is not ahead of, a raise has to follow the reset. {}. {}",
                    right_serial(None),
                    FRESH_TRANSFER
                ));
            }
            Self::Missing { wrote } => {
                let mut step = format!("run `{}`. {}", raise(None), right_serial(None));
                for serial in wrote.into_iter().flatten() {
                    step.push_str(&format!(". This node wrote serial {serial} once"));
                }
                format!("{step}. {FRESH_TRANSFER}")
            }
            // A reset starts the history again at the serial of the row, so a raise after it
            // reaches further.
            Self::Fenced { lowest, highest } => {
                let estimate = lowest.plus(PAST_THE_ROW - 1);
                let run = match highest.distance_from(lowest) >= PAST_THE_ROW - 1 {
                    true => format!(
                        "run `{}`. That serial is an estimate, {PAST_THE_ROW} past the one of the \
                         witness. If each secondary answers and the old server did not run after \
                         the backup, {lowest} is enough",
                        raise(Some(estimate))
                    ),
                    false => format!(
                        "run `{}`, the last serial that has room",
                        raise(Some(highest))
                    ),
                };
                format!(
                    "{run}. {}. Only if none of these is right, first run `{reset}`, and then the \
                     raise. {FRESH_TRANSFER}",
                    right_serial(Some((lowest, highest)))
                )
            }
        };
        if max_expire {
            step.push_str(". ");
            step.push_str(EXPIRE_TO_GIVE);
        }
        Some(step)
    }
}

/// What makes the serial of a raise right, for each text that names one. The start after the raise
/// serves the successor of the serial, so the successor is what each secondary compares. `room` is the
/// first and the last serial that the raise takes, where the history of the apex bounds it.
fn right_serial(room: Option<(Serial, Serial)>) -> String {
    let mut rule = String::from(
        "Ask each secondary for its SOA. After a raise the zone serves the serial one past the one \
         that you give, and that one has to be ahead of the serial of each secondary: 1 to \
         2147483647 past it, where 0 follows 4294967295",
    );
    if let Some((lowest, highest)) = room {
        rule.push_str(&format!(
            ". The raise takes a serial from {lowest} to {highest}, so the zone can serve {} to {}",
            lowest.plus(1),
            highest.plus(1)
        ));
    }
    rule
}

/// The way out where the serials of the secondaries lie so far apart that none is ahead of each.
const FRESH_TRANSFER: &str = "If no serial is right, a secondary needs a fresh transfer: delete its \
                              copy of the zone there";

/// The words for the place that `--max-expire` has in a printed raise.
pub(super) const EXPIRE_TO_GIVE: &str = "As <seconds>, give the largest SOA EXPIRE that a secondary \
                                         can hold for the zone";

/// The serials that this node wrote in the signed versions of `zone` at `apex`, of the committed one
/// and of the next one. Each one is a fact and no base for a number: the serial of a version and the
/// serials of the secondaries can lie on two sides of the wrap. A version of another apex and one that
/// does not read say nothing.
fn wrote(state_root: &Path, zone: &ZoneId, apex: &Name<'_>) -> [Option<Serial>; 2] {
    [Which::Committed, Which::Next].map(|which| {
        let header = read_header(state_root, zone, which).ok()??;
        let same = header.apex().wire().eq_ignore_ascii_case(apex.wire());
        same.then(|| header.version().serial)
    })
}

/// Whether a raise at the apex of `candidate` needs `--max-expire`: no zone that the server serves
/// there states an EXPIRE.
pub(super) fn needs_max_expire(candidate: Candidate<'_>) -> bool {
    match candidate {
        Candidate::Zone(zone) => !witnessed(zone),
        Candidate::Copy => false,
        Candidate::Nothing => true,
    }
}

/// Who a stop of the witness holds, for its way out.
pub(super) enum StoppedAt {
    Unsigned,
    /// A signed zone, with the answer of [`needs_max_expire`].
    Signed(HeldRow, bool),
    /// An apex whose row belongs to an open change of the signing.
    Open,
}

impl StoppedAt {
    /// The case of `candidate` at `name` with the row `row`, a row that is fenced or that a loss took
    /// away.
    pub(super) fn of(
        protected: &Protected,
        name: &Name<'_>,
        candidate: Candidate<'_>,
        row: Option<&WitnessRow>,
    ) -> Self {
        if protected.is_changing(name) {
            return Self::Open;
        }
        match protected.signs(name, candidate) {
            true => {
                let row = row.and_then(witnessed_of);
                let lost = row.is_none();
                let row = HeldRow::of(row.as_ref(), false, lost);
                Self::Signed(row, needs_max_expire(candidate))
            }
            false => Self::Unsigned,
        }
    }

    /// [`HeldRow::with_wrote`] for a signed zone.
    pub(super) fn with_wrote(self, state_root: &Path, zone: &ZoneId, apex: &Name<'_>) -> Self {
        match self {
            Self::Signed(row, max_expire) => {
                Self::Signed(row.with_wrote(state_root, zone, apex), max_expire)
            }
            at => at,
        }
    }

    /// The way out in whole sentences, which start with `lead` for a signed zone, or `None` for an
    /// unsigned zone, whose text has words of its own.
    pub(super) fn words(self, name: &Name<'_>, lead: &str) -> Option<String> {
        match self {
            Self::Unsigned => None,
            Self::Open => Some(open_change(name)),
            Self::Signed(row, max_expire) => {
                let step = row.step(&name.to_string(), max_expire)?;
                Some(format!("{lead}{step}. Then start the server"))
            }
        }
    }
}

/// The way out of an apex whose row belongs to an open change of the signing, where the store refuses
/// each command of the witness.
pub(super) fn open_change(name: &Name<'_>) -> String {
    format!(
        "A step of the signing of {name} did not end, and it owns the row of {name} in the serial \
         witness, so no command of the witness changes that row now. Start the server with the build \
         that signed the zone, which ends the step"
    )
}

/// The sentence that a text for many zones has where a signed zone is among them.
pub(super) const NO_ACCEPT_FOR_SIGNED: &str = "`tadoru zone witness accept` writes no row of a signed \
                                               zone, and names the raise of each one that it leaves \
                                               out";

/// What comes before the move of a key file that does not read, after a loss of the facts of the
/// signing. Without the file, `accept` takes its zone for one that was never signed.
pub(super) const RAISE_BEFORE_A_MOVE: &str = "Before you move a key file away, run `tadoru \
                                               zone witness raise` for its zone, with a serial past \
                                               the one of each secondary";

/// The reset of the history at `name`, as a whole sentence, or the words of the open change that owns
/// the row.
pub(super) fn reset_way(name: &Name<'_>, protected: &Protected) -> String {
    match protected.is_changing(name) {
        true => open_change(name),
        false => format!(
            "Stop the server, and run `{}` to start its history again on purpose",
            PrintedCommand::Reset {
                apex: &name.to_string()
            }
        ),
    }
}
