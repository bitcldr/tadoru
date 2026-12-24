//! `versions.json`: this build and the machine that it runs on, with no name of the machine.

use config::Roots;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub(super) struct Versions {
    command: Build,
    /// The server that answered, which can be another build than this command.
    pub(super) server: Option<super::live::Server>,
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
    /// The three numbers of the kernel version alone, because a build of a kernel can name a host.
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
            server: None,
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

impl Versions {
    /// The measurements that this system did not give, for the manifest.
    pub(super) fn unmeasured(&self) -> impl Iterator<Item = &'static str> {
        [
            ("kernel version", self.system.kernel.is_none()),
            ("processor cores", self.system.cores.is_none()),
            ("memory", self.system.memory_bytes.is_none()),
            (
                "free room of the config root",
                self.free_bytes.config.is_none(),
            ),
            (
                "free room of the state root",
                self.free_bytes.state.is_none(),
            ),
        ]
        .into_iter()
        .filter_map(|(part, absent)| absent.then_some(part))
    }
}

fn free_at(root: &std::path::Path) -> Option<u64> {
    let figures = rustix::fs::statvfs(root).ok()?;
    figures.f_bavail.checked_mul(figures.f_frsize)
}

/// The first numbers of the release of a kernel, three at most, such as `6.12.120`. What follows them
/// is the text of the person who built the kernel, and it can be an address.
pub(super) fn kernel_of(release: &str) -> Option<String> {
    let mut numbers = Vec::new();
    for step in release.splitn(4, '.').take(3) {
        let end = step.find(|c: char| !c.is_ascii_digit());
        let number = &step[..end.unwrap_or(step.len())];
        if number.is_empty() {
            break;
        }
        numbers.push(number);
        if end.is_some() {
            break;
        }
    }
    (!numbers.is_empty()).then(|| numbers.join("."))
}

/// The bytes of `MemTotal` of `/proc/meminfo`.
pub(super) fn memory_of(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}
