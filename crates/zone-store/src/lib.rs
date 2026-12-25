//! The files of the zones in the state root: the journal of each zone with its side files, the
//! file of what the stub zones learned, the files of the copy of each secondary zone, the files of
//! the signed version of each zone, and the file of the zone clock. `config` calls the writes of a journal, under its gate or with the server
//! stopped. A caller outside `config` names the reads of the journal, and the writes of the other
//! files that its crate may name. This crate never names `config`.

pub mod journal;
pub mod learned_stubs;
mod place;
pub mod secondary_copies;
pub mod signed_zones;
pub mod telemetry;
pub mod zone_clock;

/// The mode a config file is created with.
///
/// Readable by the service account and its group, and by nobody else. The
/// config directory is 0750 for the same reason: what is in it is not secret,
/// and it is nobody else's business.
pub const CONFIG_FILE_MODE: u32 = 0o640;

/// The mode a directory this crate creates is given.
pub const DIRECTORY_MODE: u32 = 0o750;

/// The folder of the zones, which has the same name under the config root and under the state
/// root.
pub mod zones {
    // The name lives in `tadoru-core`, so that the reads of the config root name it with no edge
    // to this crate. Its path here stays.
    pub use tadoru_core::zone_folder::DIR;
}
