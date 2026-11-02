//! The fuzz targets of a transfer. The checks live here rather than in `fuzz/`, so that `cargo
//! test` runs every seed and every regression through them, with no nightly toolchain. The target
//! `notify_read` reads its inputs through `inputs` too.

mod pack;
mod read;

#[cfg(fuzzing)]
pub use pack::transfer_pack_for_fuzzing;
#[cfg(fuzzing)]
pub use read::transfer_read_for_fuzzing;

/// The seeds and the regressions of `target`, each file read whole. The seed directory must read,
/// and so must each file. The regression directory is optional, because a target that never
/// failed has none: only its absence is passed over, and any other error fails the replay
/// (review R-AX-005).
#[cfg(test)]
pub(crate) fn inputs(target: &str) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    read_inputs(
        &root.join("seeds").join(target),
        &root.join("regressions").join(target),
    )
}

#[cfg(test)]
#[allow(clippy::panic)]
fn read_inputs(
    seeds: &std::path::Path,
    regressions: &std::path::Path,
) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut entries: Vec<std::path::PathBuf> = Vec::new();
    for (dir, optional) in [(seeds, false), (regressions, true)] {
        match std::fs::read_dir(dir) {
            Ok(read) => entries.extend(read.map(|entry| match entry {
                Ok(entry) => entry.path(),
                Err(error) => panic!("reading an entry of {}: {error}", dir.display()),
            })),
            Err(error) if optional && error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("reading {}: {error}", dir.display()),
        }
    }
    entries
        .into_iter()
        .map(|path| match std::fs::read(&path) {
            Ok(bytes) => (path, bytes),
            Err(error) => panic!("reading {}: {error}", path.display()),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::read_inputs;
    use std::path::Path;

    fn here(path: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
    }

    /// The seeds of a target read, and a regression directory that is not there is passed over.
    #[test]
    fn a_missing_regression_directory_is_passed_over() {
        let read = read_inputs(
            &here("fuzz/seeds/transfer_pack"),
            &here("fuzz/regressions/none"),
        );
        assert!(!read.is_empty());
    }

    /// A seed directory that is not there fails the replay.
    #[test]
    #[should_panic(expected = "reading")]
    fn a_missing_seed_directory_fails() {
        read_inputs(&here("fuzz/seeds/none"), &here("fuzz/regressions/none"));
    }

    /// A regression directory that is there but does not read, here a file, fails the replay.
    #[test]
    #[should_panic(expected = "reading")]
    fn a_regression_directory_that_does_not_read_fails() {
        read_inputs(&here("fuzz/seeds/transfer_pack"), &here("Cargo.toml"));
    }
}
