//! `versions.json`: this build and the machine that it runs on, with no name of the machine.

use config::Roots;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub(super) struct Versions {
    command: Build,
    system: System,
    /// The free bytes of the file system of each root, for a user that is not root.
    free_bytes: Free,
}

#[derive(Debug, Serialize)]
struct Build {
    version: &'static str,
    build: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct System {
    os: &'static str,
    arch: &'static str,
    /// The kernel version in digits and dots alone, because a build of a kernel can name a host.
    kernel: Option<String>,
    cores: Option<usize>,
    memory_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct Free {
    config: Option<u64>,
    state: Option<u64>,
}

impl Versions {
    pub(super) fn read(roots: &Roots) -> Self {
        let text = |path: &str| std::fs::read_to_string(path).ok();
        Self {
            command: Build {
                version: crate::RELEASE_VERSION,
                build: crate::BUILD,
            },
            system: System {
                os: std::env::consts::OS,
                arch: std::env::consts::ARCH,
                kernel: text("/proc/sys/kernel/osrelease").and_then(|text| kernel_of(&text)),
                cores: std::thread::available_parallelism()
                    .ok()
                    .map(std::num::NonZeroUsize::get),
                memory_bytes: text("/proc/meminfo").and_then(|text| memory_of(&text)),
            },
            free_bytes: Free {
                config: free_at(&roots.config.path),
                state: free_at(&roots.state.path),
            },
        }
    }
}

fn free_at(root: &std::path::Path) -> Option<u64> {
    let figures = rustix::fs::statvfs(root).ok()?;
    figures.f_bavail.checked_mul(figures.f_frsize)
}

/// The digits and dots that the release of a kernel starts with, such as `6.12.120`.
pub(super) fn kernel_of(release: &str) -> Option<String> {
    let end = release
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(release.len());
    let version = release[..end].trim_end_matches('.');
    (!version.is_empty()).then(|| version.to_owned())
}

/// The bytes of `MemTotal` of `/proc/meminfo`.
pub(super) fn memory_of(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}
