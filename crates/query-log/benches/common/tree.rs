//! The place of the stores of a bench, the settings and the hold of a store there, and the copy of
//! a store for a case that changes it.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use query_log::flow::Settings;
use query_log::{Hold, KeepBackupsOut, Privacy, Retention};
use tempfile::TempDir;

/// A hold of `prune.lock` that no backup holds.
pub fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

/// The settings of a store on the disk with the defaults of retention.
pub fn settings() -> Settings {
    let retention = Retention::default();
    let mib = retention.max_bytes >> 20;
    Settings {
        privacy: Privacy::STORE_ALL,
        size_bound: query_log::segment::segment_bytes(mib),
        stats_days: u32::try_from(retention.stats_max_age.as_secs() / 86_400).unwrap_or(u32::MAX),
        log_bytes: retention.max_bytes,
        retention_days: u32::try_from(retention.max_age.as_secs() / 86_400).unwrap_or(u32::MAX),
        rollups_bytes: None,
    }
}

/// The folder of the stores of a run: a new temporary folder under `TADORU_BENCH_DIR`, or under
/// the temporary folder of the system. With `TADORU_BENCH_KEEP=1` it stays after the run.
pub struct Base {
    held: TempDir,
    keep: bool,
}

impl Base {
    pub fn from_env() -> Self {
        let held = match std::env::var_os("TADORU_BENCH_DIR") {
            Some(dir) => tempfile::tempdir_in(dir),
            None => tempfile::tempdir(),
        }
        .expect("the folder of the bench");
        let keep = std::env::var("TADORU_BENCH_KEEP").is_ok_and(|keep| keep == "1");
        Self { held, keep }
    }

    pub fn path(&self) -> &Path {
        self.held.path()
    }

    /// End the run: the folder goes, or stays where the run keeps it.
    pub fn finish(self, what: &str) {
        if self.keep {
            let kept = self.held.keep();
            println!("{what}: the fixtures stay in {}", kept.display());
        }
    }
}

/// Copy the store in `from` to the new folder `to`, file by file, each folder with the mode of
/// its source, so the layer trusts the copy as it trusts the store.
pub fn copy(from: &Path, to: &Path) {
    fs::create_dir(to).expect("the folder of the copy");
    let mode = fs::metadata(from)
        .expect("the folder of the store")
        .permissions();
    fs::set_permissions(to, fs::Permissions::from_mode(mode.mode())).expect("the mode of a copy");
    for entry in fs::read_dir(from).expect("the folder of the store") {
        let entry = entry.expect("an entry of the store");
        let (path, into): (PathBuf, PathBuf) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type().expect("the kind of an entry");
        if kind.is_dir() {
            copy(&path, &into);
        } else if kind.is_file() {
            fs::copy(&path, &into).expect("the copy of a file of the store");
        }
    }
}
