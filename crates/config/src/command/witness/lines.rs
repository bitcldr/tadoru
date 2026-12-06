//! The lines that the commands of `tadoru zone witness` print.
//!
//! The command line prints these lines and nothing of its own, so the words of each command are
//! held by the tests of this crate.

use state::{
    AuditState, IntendedRow, QuarantineRow, SettledCommand, WitnessCommandKind, WitnessContent,
    WitnessFound, WitnessState,
};

use super::{WitnessAccepted, WitnessCommandDone, WitnessListing};

/// Who settles an audited command that the last run left, for the words of its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Settler {
    /// A restore, after its files or in its preflight.
    Restore,
    /// The dry run of a restore, or the preview of its merge, which settles what the run settles.
    DryRun,
    /// `accept`, `raise` or `reset`, as it opens the witness.
    Command,
}

impl Settler {
    /// The subject and the verb of the line.
    fn settled(self) -> &'static str {
        match self {
            Self::Restore => "the restore settled",
            Self::DryRun => "the restore would settle",
            Self::Command => "this command settled",
        }
    }

    /// When to read the rows of the witness, for an entry whose audit row is gone.
    fn read_after(self) -> &'static str {
        match self {
            Self::Restore | Self::DryRun => " after the restore",
            Self::Command => " with `tadoru zone witness list`",
        }
    }
}

/// The line of one settle of an audited command, in the words of the line of a start.
pub(super) fn settle_line(by: Settler, settled: &SettledCommand) -> String {
    let command = hex(&settled.command);
    let verb = by.settled();
    let Some(intent) = settled.summary.as_deref() else {
        return format!(
            "{verb} entry {command} of the serial witness as unknown: its audit row is gone, so \
             nothing says which rows its command intended. Read the rows of the witness{}, and run \
             the command again where they are not what you meant",
            by.read_after()
        );
    };
    match settled.state {
        AuditState::Applied => format!(
            "{verb} command {command} of the serial witness, which did not finish: it landed \
             ({intent})"
        ),
        AuditState::Failed => format!(
            "{verb} command {command} of the serial witness, which did not finish: it did not \
             land, so run it again ({intent})"
        ),
        AuditState::Unknown | AuditState::Received => format!(
            "{verb} command {command} of the serial witness as unknown: nothing proves whether it \
             landed. Compare the rows of the witness with {intent}, and run it again where they \
             differ"
        ),
    }
}

/// The line of a command of `tadoru zone witness` for one settle of an audited command that the
/// last run did not finish, as the open of the command settles it.
pub fn command_settle_line(settled: &SettledCommand) -> String {
    settle_line(Settler::Command, settled)
}

/// The octets as lowercase hexadecimal.
pub(in crate::command) fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// The apex in lowercased wire form as text with its root dot, or in hexadecimal where it reads as
/// no name, which no write of the store makes.
pub(in crate::command) fn apex_shown(apex: &[u8]) -> String {
    match dns_proto::Name::parse(apex, 0) {
        Ok((name, end)) if end == apex.len() => name.to_string(),
        _ => format!("apex {}", hex(apex)),
    }
}

/// A time in seconds since 1970 as `YYYY-MM-DD HH:MM:SS UTC`, the shape that the command line and
/// the log give a time. A time before 1970 or past the year 9999, which no write makes, is given in
/// seconds.
pub(in crate::command) fn utc_text(at: i64) -> String {
    if !(0..=253_402_300_799).contains(&at) {
        return format!("{at} seconds since 1970");
    }
    let (days, rest) = (at.div_euclid(86_400), at.rem_euclid(86_400));
    let (hour, minute, second) = (rest / 3600, (rest % 3600) / 60, rest % 60);
    // The civil date from the count of days, by the algorithm of Howard Hinnant, as
    // `state::backup::stamp` works it out.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// The words of a state of a row.
fn state_word(state: WitnessState) -> &'static str {
    match state {
        WitnessState::Served => "served",
        WitnessState::Fenced => "fenced",
    }
}

/// F, W and the state of a row, as a command prints them.
pub(super) fn content_words(content: &WitnessContent) -> String {
    format!(
        "first {}, serial {}, {}",
        content.first,
        content.serial,
        state_word(content.state)
    )
}

/// An EXPIRE in seconds, or the word for none.
fn expire_words(expire: Option<u32>) -> String {
    expire.map_or_else(|| String::from("unknown"), |expire| expire.to_string())
}

/// The line of the whole-zone time of one apex: the deadline that the quarantine row records, and
/// the serials that the zone must serve past its arc of old serials. An arc that no serial passes
/// names `raise` with `--old-serials`. It says nothing that holds only while zone transfers are
/// open, since the binary can open the witness while transfers stay shut.
fn quarantine_line(row: &QuarantineRow) -> String {
    let past = match (row.old.ahead(), row.old.is_every()) {
        (Some(ahead), _) if ahead.span() == 0 => format!(
            "it serves serial {}, the one serial ahead of every serial from {} to {}",
            ahead.first(),
            row.old.first(),
            row.old.last()
        ),
        (Some(ahead), _) => format!(
            "it serves a serial from {} to {}, ahead of {}",
            ahead.first(),
            ahead.last(),
            match row.old.span() {
                0 => row.old.first().to_string(),
                _ => format!(
                    "every serial from {} to {}",
                    row.old.first(),
                    row.old.last()
                ),
            }
        ),
        (None, true) => String::from(
            "`tadoru zone witness raise` with `--old-serials` names the serials that its \
             secondaries can hold and it serves past them, since the serials of its old history \
             are not known",
        ),
        (None, false) => format!(
            "`tadoru zone witness raise` with `--old-serials` names the serials that its \
             secondaries can hold and it serves past them, since its old serials from {} to {} \
             span 2^31 - 1 steps or more, and no serial is ahead of them",
            row.old.first(),
            row.old.last()
        ),
    };
    format!(
        "{}: its whole-zone time ends at {} (max-expire {}) and once {past}: until then, no \
         IXFR answer of this node sends differences of the apex",
        apex_shown(&row.apex),
        utc_text(row.until.value()),
        expire_words(row.max_expire)
    )
}

/// The lines of what the open of a command found and settled: a store made again after a loss,
/// and each settle of an audited command that the last run left.
fn opened_lines(found: &WitnessFound, settled: &[SettledCommand]) -> Vec<String> {
    let mut lines = Vec::new();
    let made_again = |moved: &[std::path::PathBuf], cause: String| {
        let mut lines = vec![format!(
            "the serial witness was lost{cause}, so this command made it again with the mark of a \
             lost history: each zone at an apex with no row stops until `tadoru zone witness \
             accept` or `tadoru zone witness raise`"
        )];
        lines.extend(
            moved
                .iter()
                .map(|moved| format!("moved {} aside", moved.display())),
        );
        lines
    };
    match found {
        WitnessFound::Lost { moved } => lines.extend(made_again(moved, String::new())),
        WitnessFound::Damaged { moved, problem } => {
            lines.extend(made_again(moved, format!(": {problem}")));
        }
        WitnessFound::First
        | WitnessFound::Unmarked
        | WitnessFound::Marked
        | WitnessFound::Unowned { .. } => {}
    }
    lines.extend(settled.iter().map(command_settle_line));
    lines
}

impl WitnessListing {
    /// The lines that `tadoru zone witness list` prints: what stands of the witness, and for a store
    /// that reads, its store row, each row with its first and last serial, whether it has a digest,
    /// its state, its zone, its time and its largest EXPIRE, each row past the bound with its way
    /// out, and the end of the whole-zone time of each apex that has a quarantine row.
    pub fn lines(&self) -> Vec<String> {
        let (file, rows, copies) = match self {
            Self::NotMade => {
                return vec![String::from(
                    "the serial witness does not exist yet: no start of the server made it",
                )];
            }
            Self::FirstStartUnfinished => {
                return vec![String::from(
                    "the first start of the serial witness did not finish, so not every row is \
                     written. The next start finishes it, and keeps each row",
                )];
            }
            Self::Older { version } => {
                return vec![format!(
                    "the serial witness is of an older build, at version {version} of its schema. \
                     The next start or command brings it to this build. Start the server once, \
                     then stop it and list it again"
                )];
            }
            Self::Pending => {
                return vec![String::from(
                    "the serial witness holds a log of writes beside its file, which the next \
                     start or command folds in, so this lists no row until then. Start the \
                     server once, then stop it and list it again",
                )];
            }
            Self::Lost { cause } => {
                return vec![format!(
                    "the serial witness is lost: {cause}. The next start, or `tadoru zone witness \
                     accept`, `raise` or `reset`, makes it again with the mark of a lost history"
                )];
            }
            Self::UnmarkedLoss { cause } => {
                return vec![format!(
                    "{cause}, and the mark that the serial witness exists is gone too, so nothing \
                     says whether a history stands. Start the server first, which reads it as a \
                     lost witness and makes it again"
                )];
            }
            Self::Read { file, rows, copies } => (file, rows, copies),
        };
        let mut lines = vec![format!(
            "the serial witness was made at {}, lineage {}",
            utc_text(file.made_at.value()),
            hex(&file.lineage)
        )];
        if let Some(lost) = file.history_lost {
            lines.push(format!(
                "its history was lost at {}: each zone at an apex with no row stops until `tadoru \
                 zone witness accept` or `tadoru zone witness raise`",
                utc_text(lost.value())
            ));
        }
        if rows.rows.is_empty() && rows.past_bound.is_empty() {
            lines.push(String::from("it holds no row"));
        }
        for row in &rows.rows {
            let digest = match row.digest {
                Some(_) => "digest",
                None => "no digest",
            };
            let mut line = format!(
                "{}: first {}, serial {}, {}, {digest}, zone {}, at {}, max-expire {}",
                apex_shown(&row.apex),
                row.first,
                row.serial,
                state_word(row.state),
                row.zone_id.as_deref().unwrap_or("-"),
                utc_text(row.served_at.value()),
                expire_words(row.max_expire)
            );
            if let Ok(copies) = copies
                && let Some(listed) = copies.iter().find(|listed| listed.apex == row.apex)
            {
                line.push_str(&match &listed.copy {
                    Ok(serial) => format!(
                        ", secondary zone {}, its copy holds serial {serial}",
                        listed.zone
                    ),
                    Err(why) => format!(", secondary zone {} {why}", listed.zone),
                });
            }
            if let Some(spent) = row.spent_at {
                line.push_str(&format!(
                    ", history spent at {}: its zone stops until `tadoru zone witness reset {}`",
                    utc_text(spent.value()),
                    apex_shown(&row.apex)
                ));
            }
            lines.push(line);
        }
        for row in &rows.past_bound {
            let apex = apex_shown(&row.apex);
            lines.push(format!(
                "{apex}: first {}, serial {}, at or past 2^31 from its first serial: its zone \
                 stops until `tadoru zone witness reset {apex}`",
                row.first, row.serial
            ));
        }
        lines.extend(rows.quarantine.iter().map(quarantine_line));
        if let Err(why) = copies {
            lines.push(format!(
                "the copies of the secondary zones were not read, since {why}, so no row names one"
            ));
        }
        lines
    }
}

impl WitnessCommandDone {
    /// The lines that `accept`, `raise` or `reset` prints once its rows landed: what its open
    /// found and settled, each row before and after, the end of the whole-zone time of each apex,
    /// what a secondary needs after a reset, and a settle or a read after step 3 that
    /// failed.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = opened_lines(&self.found, &self.settled);
        lines.extend(self.written_lines());
        lines
    }

    /// The lines of what the command wrote, without what its open found.
    fn written_lines(&self) -> Vec<String> {
        let secondary = self.copy.as_ref().map(|copy| &copy.zone);
        let mut lines: Vec<String> = self
            .rows
            .iter()
            .map(|row| row_line(row, secondary))
            .collect();
        if let (Some(copy), None) = (&self.copy, self.command) {
            lines.push(format!(
                "{}: the serial witness holds no row, so the reset deletes the copy of secondary \
                 zone {} alone, and writes no row and no audit row",
                copy.apex, copy.zone
            ));
        }
        lines.extend(self.quarantine.iter().map(quarantine_line));
        if self.kind == WitnessCommandKind::Reset {
            for row in &self.rows {
                let apex = apex_shown(&row.apex);
                let until = self
                    .quarantine
                    .iter()
                    .find(|quarantine| quarantine.apex == row.apex)
                    .map_or_else(
                        || String::from("the end of its whole-zone time"),
                        |quarantine| utc_text(quarantine.until.value()),
                    );
                lines.push(format!(
                    "a secondary of {apex} that holds a serial of its history before the reset \
                     can take the next serials for older ones. Where a secondary transfers the \
                     zone from this node, start a fresh transfer of the whole zone on it, or wait \
                     until its copy expires, by {until} at the latest"
                ));
            }
        }
        if let Some(copy) = &self.copy {
            lines.push(copy.line());
        }
        if let Some(error) = &self.unread {
            lines.push(format!(
                "the rows landed, and the quarantine rows did not read back: {error}. `tadoru \
                 zone witness list` shows them"
            ));
        }
        if let Some(error) = &self.unsettled {
            lines.push(format!(
                "the rows landed, and the settle of the audit row failed: {error}. The next start \
                 or command settles it"
            ));
        }
        if let Some(command) = &self.command {
            lines.push(format!(
                "{} landed as command {}",
                kind_word(self.kind),
                hex(command)
            ));
        }
        lines
    }

    /// The exit status of the command: 1 where the delete of the copy of a secondary after a reset
    /// failed, so a reset again is owed before the start, and 0 otherwise.
    pub fn exit(&self) -> u8 {
        match self
            .copy
            .as_ref()
            .is_some_and(|copy| matches!(copy.deleted, super::command::CopyDeleted::Failed(_)))
        {
            true => 1,
            false => 0,
        }
    }
}

/// The word of a command of the witness.
fn kind_word(kind: WitnessCommandKind) -> &'static str {
    match kind {
        WitnessCommandKind::Accept => "accept",
        WitnessCommandKind::Raise => "raise",
        WitnessCommandKind::Reset => "reset",
    }
}

/// The line of one row of an audited command: the row after it, and the row before it. A row that
/// goes names `secondary`, the secondary zone at its apex, where one holds it.
fn row_line(row: &IntendedRow, secondary: Option<&zone::ZoneId>) -> String {
    let apex = apex_shown(&row.apex);
    match (&row.old, &row.new) {
        (Some(old), Some(new)) => {
            format!("{apex}: {}, was {}", content_words(new), content_words(old))
        }
        (None, Some(new)) => format!("{apex}: {}, a new row", content_words(new)),
        (Some(old), None) if let Some(zone) = secondary => format!(
            "{apex}: the row is gone, since secondary zone {zone} holds the apex and its serial is \
             its primary's, and its quarantine row stays. It was {}",
            content_words(old)
        ),
        (Some(old), None) => format!(
            "{apex}: the row is gone, since no zone of the running revision serves the apex, and \
             its quarantine row stays. It was {}",
            content_words(old)
        ),
        (None, None) => format!("{apex}: no row, before or after"),
    }
}

impl WitnessAccepted {
    /// The lines that `accept` prints: what its open found and settled, the rows that it wrote,
    /// each zone that it left out with its reason and its way out, and the sentence of a run that
    /// found no zone stopped.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = opened_lines(&self.found, &self.settled);
        if let Some(written) = &self.written {
            lines.extend(written.written_lines());
        }
        lines.extend(
            self.left_out
                .iter()
                .map(|(zone, why)| format!("zone {zone} is left out: {why}")),
        );
        if self.written.is_none() && self.left_out.is_empty() {
            lines.push(String::from(
                "no zone of the running revision is stopped by a fenced row or a lost history, so \
                 accept has nothing to write",
            ));
        }
        lines
    }

    /// The exit status of `accept`: 1 where it left a zone out, and 0 where it wrote every zone
    /// that the witness stops, or found none.
    pub fn exit(&self) -> u8 {
        match self.left_out.is_empty() {
            true => 0,
            false => 1,
        }
    }
}
