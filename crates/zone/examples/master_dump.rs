//! Print the records that the reader of this build reads from one master file, one to a line, as
//! `named-checkzone -D` prints them, or the refusal. `differential/layouts.sh` compares the two
//! readings (`docs/09-authoritative-zones/04-zone-files.md`).
//!
//! ```text
//! cargo run -p zone --example master_dump -- home.arpa case.zone
//! ```
//!
//! Each line is the owner, the lifetime, the class and the type, then the data, with every name
//! absolute. The lines are sorted, so two readings of one zone print the same text. A refusal goes
//! to standard output as `refused: ` and its message, with the exit status 1, so the probe reads
//! both from one place. A missing argument or file is the exit status 2.

use std::process::ExitCode;

use dns_proto::Name;
use zone::{Zone, ZoneId};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(apex), Some(path)) = (args.next(), args.next()) else {
        eprintln!("usage: master_dump APEX FILE");
        return ExitCode::from(2);
    };
    let Some(apex) = Name::from_text(&apex) else {
        eprintln!("master_dump: {apex} is not a name");
        return ExitCode::from(2);
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("master_dump: {path}: {error}");
            return ExitCode::from(2);
        }
    };
    let Ok(id) = ZoneId::new("probe") else {
        return ExitCode::from(2);
    };
    match Zone::read(id, apex, &text) {
        Ok(zone) => {
            let mut lines: Vec<String> = zone
                .holds()
                .map(|record| {
                    let rtype = record.record_type();
                    let ttl = record.ttl.seconds();
                    format!("{} {ttl} IN {rtype} {}", record.name, record.rdata)
                })
                .collect();
            lines.sort();
            for line in lines {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err(refused) => {
            println!("refused: {refused}");
            ExitCode::from(1)
        }
    }
}
