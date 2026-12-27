//! What `config` checks about each setting, as a table that a schema and a test can read.
//!
//! Each file has its table beside the consts that its checks read, such as [`Server::RULES`], so a
//! limit names the const and does not copy its number. The tests below hold each rule to the check
//! of its file: a limit that drifts from the check fails the build, and so does a setting with no
//! rule.
//!
//! [`Server::RULES`]: crate::Server::RULES

/// What `config` checks about one setting, for the schema and for the default file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// The setting as the file spells it. A key of `[zones]` is `zones.retry`.
    pub setting: &'static str,
    /// What a schema keyword can say about it. Empty for an address, for example.
    pub limits: &'static [Limit],
    /// Whether a change of it takes effect at once.
    pub applies: Applies,
    /// The default as TOML text, for a key of one entry of an array of tables alone. A setting of
    /// the file takes its default from the code, and a test refuses `Some` there.
    pub default: Option<&'static str>,
    /// Whether the check refuses an entry of an array of tables that leaves the key out, such as
    /// `id` of a `[[source]]`. A setting of the file is never required.
    pub required: bool,
    /// Whether a block that a `PATCH` writes leaves the key out at its default even where the block
    /// of the file wrote it: `action` and `private` of a `[[source]]`, and `encrypted` of a transfer
    /// rule, so a file written back never carries a key that an older build refuses.
    pub left_out_at_default: bool,
}

/// One bound of a setting that a keyword of JSON Schema can say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// A number from `least` to `most`, both included.
    Range { least: i64, most: i64 },
    /// A number of at least this, with no top but that of its type.
    AtLeast(i64),
    /// The closed words of a setting, such as `forward` and `recurse`.
    Choices(&'static [&'static str]),
    /// A string of this many characters, from the least to the most.
    Length { least: usize, most: usize },
    /// A string of at most this many bytes.
    Bytes(usize),
    /// A string that matches this regular expression, in the syntax of JSON Schema.
    Pattern(&'static str),
    /// A list of at least this many entries.
    LeastItems(usize),
    /// A list of at most this many entries.
    MostItems(usize),
    /// An array of tables, such as `[[forward]]`, of at most this many entries.
    Tables(usize),
    /// A list whose entries are the closed words of a setting, each at most once, such as
    /// `outbound_proxy_for`. [`Limit::Choices`] holds the whole value, so a list takes this.
    ItemChoices(&'static [&'static str]),
}

/// When a change of a setting takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    /// The revision that holds the change serves it.
    AtOnce,
    /// Some changes of it wait for a restart. The description of the setting says which.
    SometimesAfterRestart,
}

impl Rule {
    /// The rule of a setting of a file, which takes its default from the code and a change of which
    /// applies at once. The builders below change the rest.
    pub const fn of(setting: &'static str, limits: &'static [Limit]) -> Self {
        Self {
            setting,
            limits,
            applies: Applies::AtOnce,
            default: None,
            required: false,
            left_out_at_default: false,
        }
    }

    /// The same rule, with a change of it taking effect as `applies` says.
    pub const fn with_applies(self, applies: Applies) -> Self {
        Self { applies, ..self }
    }

    /// The same rule, with `default` as its default in TOML text, for a key of one entry of an
    /// array of tables.
    pub const fn with_default(self, default: &'static str) -> Self {
        Self {
            default: Some(default),
            ..self
        }
    }

    /// The same rule, for a key that an entry of an array of tables cannot leave out.
    pub const fn required(self) -> Self {
        Self {
            required: true,
            ..self
        }
    }

    /// The same rule, for a key that a block written by a `PATCH` leaves out at its default even
    /// where the block of the file wrote it.
    pub const fn left_out_at_default(self) -> Self {
        Self {
            left_out_at_default: true,
            ..self
        }
    }
}

/// One array of tables of a file, such as `[[forward]]` of `server.toml`: the setting, whose rule
/// is [`Limit::Tables`], the rules of the keys of one entry, in the order that a `PATCH` writes
/// them in each block, and how two lists of it compare after the check.
#[derive(Debug, Clone, Copy)]
pub struct ArrayOfTables {
    /// The setting as the file spells it, such as `forward`.
    pub setting: &'static str,
    /// The rules of the keys of one entry, with the default that the check gives a key the entry
    /// leaves out.
    pub keys: &'static [Rule],
    /// Whether two checked files hold the same entries of this array. A list equal to the one of
    /// the file keeps the text, so an array cannot be added without it.
    pub same: Same,
    /// What an empty list and an `Unset` do to the table that holds the array.
    pub emptied: Emptied,
}

/// What an empty list and an `Unset` of an array of tables do, beside taking every block out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emptied {
    /// Both take the blocks out and leave the rest of the file, the table that holds the array
    /// included.
    BlocksGo,
    /// The table that holds the array means something with no entry in it, as `[transfer]` of
    /// `zone.toml` closes a zone. So an empty list keeps that table, and writes it where the file
    /// holds no header of it, and an `Unset` takes the table out with its header.
    KeepsTable,
    /// Both take the blocks out, and the header of the table that holds the array goes with them
    /// where nothing else is under it, as `[update]` of `zone.toml`, which the check refuses with
    /// no rule. A table with more under it, as `[update]` with `[update.aging]`, stays.
    BareTableGoes,
}

/// Whether two checked texts of one file hold the same entries of one array of tables, by the
/// checked type of that file. One variant per file with an array of tables.
#[derive(Debug, Clone, Copy)]
pub enum Same {
    /// An array of `server.toml`, compared on two checked [`crate::Server`]s.
    Server(fn(&crate::Server, &crate::Server) -> bool),
    /// An array of `blocking.toml`, compared on two checked [`crate::Blocking`]s.
    Blocking(fn(&crate::Blocking, &crate::Blocking) -> bool),
    /// An array of `clients.toml`, compared on two checked [`crate::clients::Checked`]s.
    Clients(fn(&crate::clients::Checked, &crate::clients::Checked) -> bool),
    /// An array of `zone.toml`, compared on the two values that it gives over `[zones]`.
    Zone(fn(&zone::Overrides, &zone::Overrides) -> bool),
    /// An array of `zone.toml` that the update policy of the zone holds, which no value over
    /// `[zones]` does, compared on the two checked policies: `None` where the file names no rule.
    ZonePolicy(fn(Option<&zone::UpdatePolicy>, Option<&zone::UpdatePolicy>) -> bool),
}

/// Whether two checked `server.toml` files hold the same forwards.
fn same_forwards(old: &crate::Server, new: &crate::Server) -> bool {
    old.forwards() == new.forwards()
}

/// Whether two checked `server.toml` files hold the same negative trust anchors.
fn same_anchors(old: &crate::Server, new: &crate::Server) -> bool {
    old.negative_anchors() == new.negative_anchors()
}

/// The arrays of tables of `server.toml`.
const SERVER_ARRAYS: &[ArrayOfTables] = &[
    ArrayOfTables {
        setting: "forward",
        keys: crate::raw::Forward::RULES,
        same: Same::Server(same_forwards),
        emptied: Emptied::BlocksGo,
    },
    ArrayOfTables {
        setting: "negative_trust_anchor",
        keys: crate::raw::NegativeTrustAnchor::RULES,
        same: Same::Server(same_anchors),
        emptied: Emptied::BlocksGo,
    },
    ArrayOfTables {
        setting: "zones.transfer.allow",
        keys: crate::raw::TransferAllow::RULES,
        same: Same::Server(same_default_transfers),
        emptied: Emptied::BlocksGo,
    },
];

/// Whether two checked `server.toml` files hold the same rules of `[[zones.transfer.allow]]`.
fn same_default_transfers(old: &crate::Server, new: &crate::Server) -> bool {
    old.zone_defaults().transfer() == new.zone_defaults().transfer()
}

/// Whether two checked `zone.toml` files hold the same rules of `[[transfer.allow]]`. No
/// `[transfer]` table and a table with no rule are two answers: the rules of `[zones]`, and none.
fn same_zone_transfers(old: &zone::Overrides, new: &zone::Overrides) -> bool {
    old.transfer() == new.transfer()
}

/// Whether two checked `zone.toml` files hold the same rules of `[[update.allow]]`. The aging
/// beside them is not part of the array, so it does not count.
fn same_update_rules(old: Option<&zone::UpdatePolicy>, new: Option<&zone::UpdatePolicy>) -> bool {
    old.map(zone::UpdatePolicy::rules) == new.map(zone::UpdatePolicy::rules)
}

/// The arrays of tables of `zone.toml`. An `[update]` with no rule is refused by the check, so an
/// empty list of `update.allow` keeps no table: a bare `[update]` header goes with the blocks, and
/// where `[update.aging]` stays beside them, the check refuses the file. A body that takes
/// `update.aging` out too closes the zone.
const ZONE_ARRAYS: &[ArrayOfTables] = &[
    ArrayOfTables {
        setting: "transfer.allow",
        keys: crate::raw::TransferAllow::RULES,
        same: Same::Zone(same_zone_transfers),
        emptied: Emptied::KeepsTable,
    },
    ArrayOfTables {
        setting: "update.allow",
        keys: crate::raw::UpdateAllow::RULES,
        same: Same::ZonePolicy(same_update_rules),
        emptied: Emptied::BareTableGoes,
    },
];

/// Whether two checked `blocking.toml` files hold the same sources.
fn same_sources(old: &crate::Blocking, new: &crate::Blocking) -> bool {
    old.sources() == new.sources()
}

/// Whether two checked `blocking.toml` files hold the same `[[block]]` entries.
fn same_blocks(old: &crate::Blocking, new: &crate::Blocking) -> bool {
    old.blocks() == new.blocks()
}

/// Whether two checked `blocking.toml` files hold the same `[[allow]]` entries.
fn same_allows(old: &crate::Blocking, new: &crate::Blocking) -> bool {
    old.allows() == new.allows()
}

/// Whether two checked `blocking.toml` files hold the same pattern rules.
fn same_patterns(old: &crate::Blocking, new: &crate::Blocking) -> bool {
    old.patterns() == new.patterns()
}

/// The arrays of tables of `blocking.toml`.
const BLOCKING_ARRAYS: &[ArrayOfTables] = &[
    ArrayOfTables {
        setting: "source",
        keys: crate::raw::Source::RULES,
        same: Same::Blocking(same_sources),
        emptied: Emptied::BlocksGo,
    },
    ArrayOfTables {
        setting: "block",
        keys: crate::raw::Entry::RULES,
        same: Same::Blocking(same_blocks),
        emptied: Emptied::BlocksGo,
    },
    ArrayOfTables {
        setting: "allow",
        keys: crate::raw::Entry::RULES,
        same: Same::Blocking(same_allows),
        emptied: Emptied::BlocksGo,
    },
    ArrayOfTables {
        setting: "regex",
        keys: crate::raw::Regex::RULES,
        same: Same::Blocking(same_patterns),
        emptied: Emptied::BlocksGo,
    },
];

/// Whether two checked `clients.toml` files hold the same clients.
fn same_clients(old: &crate::clients::Checked, new: &crate::clients::Checked) -> bool {
    old.clients() == new.clients()
}

/// Whether two checked `clients.toml` files hold the same groups.
fn same_groups(old: &crate::clients::Checked, new: &crate::clients::Checked) -> bool {
    old.groups() == new.groups()
}

/// The arrays of tables of `clients.toml`.
const CLIENTS_ARRAYS: &[ArrayOfTables] = &[
    ArrayOfTables {
        setting: "client",
        keys: crate::raw::Client::RULES,
        same: Same::Clients(same_clients),
        emptied: Emptied::BlocksGo,
    },
    ArrayOfTables {
        setting: "group",
        keys: crate::raw::Group::RULES,
        same: Same::Clients(same_groups),
        emptied: Emptied::BlocksGo,
    },
];

/// The arrays of tables of the file at `path`, by the name of the file: the settings that take a
/// list of tables in a `PATCH`, by their dotted names, `zones.transfer.allow` for an array inside a
/// table. Empty for a file with none, such as `node.toml`.
pub fn arrays_of(path: &std::path::Path) -> &'static [ArrayOfTables] {
    match path.file_name().and_then(std::ffi::OsStr::to_str) {
        Some(crate::server::FILE) => SERVER_ARRAYS,
        Some(crate::blocking::FILE) => BLOCKING_ARRAYS,
        Some(crate::clients::FILE) => CLIENTS_ARRAYS,
        Some(crate::zones::META) => ZONE_ARRAYS,
        _ => &[],
    }
}

/// The array of tables that `setting` names in the file at `path`, if it names one. The setting is
/// read as a TOML key path, as the applier reads it, so `"forward"` in quotes names `forward`, and
/// `"zones".transfer.allow` names `zones.transfer.allow`. A setting that does not read names none.
pub fn array_named(path: &std::path::Path, setting: &str) -> Option<&'static ArrayOfTables> {
    let keys = toml_edit::Key::parse(setting).ok()?;
    arrays_of(path).iter().find(|array| {
        keys.iter()
            .map(toml_edit::Key::get)
            .eq(array.setting.split('.'))
    })
}

/// The array of tables inside the table that `setting` names in the file at `path`, read as
/// [`array_named`] reads it: `transfer` of `zone.toml` holds `transfer.allow`, and
/// `zones.transfer` of `server.toml` holds `zones.transfer.allow`. A `PATCH` sends such an array
/// by its own name, so the API refuses the table that holds it and names the array.
/// `[zones]` itself holds no array of its own, so `zones`
/// names none.
pub fn array_inside(path: &std::path::Path, setting: &str) -> Option<&'static ArrayOfTables> {
    let keys = toml_edit::Key::parse(setting).ok()?;
    arrays_of(path).iter().find(|array| {
        array
            .setting
            .rsplit_once('.')
            .is_some_and(|(table, _)| keys.iter().map(toml_edit::Key::get).eq(table.split('.')))
    })
}

/// The limit of a range of `u32` of the checks of a file.
pub(crate) const fn between((least, most): (u32, u32)) -> Limit {
    Limit::Range {
        least: least as i64,
        most: most as i64,
    }
}

/// The same, for a range of `u64`. Each table is a const, so a top past an `i64` fails the build
/// here rather than wrapping.
pub(crate) const fn between_u64((least, most): (u64, u64)) -> Limit {
    assert!(
        most <= i64::MAX as u64,
        "a range of a rule ends past an i64"
    );
    Limit::Range {
        least: least as i64,
        most: most as i64,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
