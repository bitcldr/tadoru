//! The directory of a zone that turns signing on, for the tests of the switch that opens signing.

use std::path::{Path, PathBuf};

/// The words of the refusal of a build where signing is not open.
pub const REFUSED: &str = "signing a zone is not open in this build";

/// Write the zone `example.test` with `[signing]` on below the config root of `dir`.
pub fn write(dir: &Path) -> PathBuf {
    let zone = dir.join("config/zones/example-test");
    std::fs::create_dir_all(&zone).expect("the directory of the zone");
    let meta = "name = \"example.test\"\nkind = \"primary\"\n\n[signing]\nenabled = true\n";
    std::fs::write(zone.join("zone.toml"), meta).expect("zone.toml");
    let records =
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";
    std::fs::write(zone.join("records.zone"), records).expect("records.zone");
    zone
}
