//! The move aside of a journal file of a zone, which the finish of a new journal, the replay of the
//! start and a remake take.

use zone::ZoneId;
use zone_store::journal::FILE;
use zone_store::journal::held::{self, Name};

/// Move the file `which` of zone `zone` in `zones` to the first free name of `updates.jnl.<name>`,
/// `updates.jnl.<name>.2` and on in its directory, such as `updates.jnl.torn`, then sync the
/// directory. The octets are synced first, through the held open, so a link, a named pipe or a
/// socket at the place is refused in its words and nothing there makes this wait. The name is
/// reserved as a new empty file, which fails where the name is taken, so no earlier file moved
/// aside is replaced. One rename then replaces only that empty file, so a crash leaves the journal
/// at one of the two names, and at worst an empty reserved file. Review found a second torn create
/// replacing the octets of the first, and then a hard link, which some file systems lack.
pub(in crate::command) fn move_aside(
    zones: &std::path::Path,
    zone: &ZoneId,
    which: Name,
    name: &str,
) -> std::io::Result<()> {
    let held = match held::reader(zones, zone, which) {
        Ok(Some(held)) => held,
        Ok(None) => return Err(std::io::ErrorKind::NotFound.into()),
        Err(unread) => {
            return Err(std::io::Error::other(format!(
                "{unread}. {}",
                unread.way_out()
            )));
        }
    };
    held.sync().map_err(std::io::Error::other)?;
    let (path, directory) = (held.path(), zones.join(zone.as_str()));
    let mut number = 1u32;
    let aside = loop {
        let file = match number {
            1 => format!("{FILE}.{name}"),
            _ => format!("{FILE}.{name}.{number}"),
        };
        let aside = directory.join(file);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&aside)
        {
            Ok(_) => break aside,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => number += 1,
            Err(error) => return Err(error),
        }
    };
    std::fs::rename(path, &aside)?;
    held::open_directory(&directory)?.sync_all()
}
