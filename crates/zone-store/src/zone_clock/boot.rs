//! The boot-time clock of the host: a clock that never steps and that counts a suspend.
//!
//! Linux gives `CLOCK_BOOTTIME`. On macOS `CLOCK_MONOTONIC` counts sleep too, while `Instant`
//! reads `CLOCK_UPTIME_RAW` there, which does not. Any other host falls back to `Instant`, and
//! there a suspend reads as a step of the wall clock.
//!
//! A wait counts by another clock, [`raw`], which stands still in a suspend. It names the boot in
//! which it counted, [`BootId`].

use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

/// The id of one boot of the host, in which the times of [`raw`] compare. Where the host gives none
/// that proves this, it is a random id of this run, so no time of another run compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BootId([u8; 16]);

impl BootId {
    /// No boot at all, for a wait whose last look proved nothing. No look has it.
    pub(super) const NONE: Self = Self([0; 16]);

    /// The id for this run, read once.
    pub(super) fn of_this_run() -> Self {
        static ID: OnceLock<BootId> = OnceLock::new();
        *ID.get_or_init(|| Self::read(Path::new("/proc")))
    }

    /// The id that `proc` proves, else a random one.
    fn read(proc: &Path) -> Self {
        let boot_id = std::fs::read_to_string(proc.join("sys/kernel/random/boot_id")).ok();
        let host_clocks = match std::fs::read_to_string(proc.join("self/timens_offsets")) {
            Ok(offsets) => no_offset(&offsets),
            Err(error) => error.kind() == ErrorKind::NotFound && no_time_namespaces(proc),
        };
        boot_id
            .filter(|_| host_clocks)
            .and_then(|text| parsed(&text))
            .unwrap_or_else(|| Self(rand::random()))
    }

    /// The id that a row holds.
    pub(super) const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The octets for a row.
    pub(super) const fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

/// Whether this kernel has no time namespaces: it shows the other namespaces of the process, and it
/// surely has no entry for one of time, such as `time` or `time_for_children`. A read that fails,
/// such as in a container that hides the entries, proves nothing.
fn no_time_namespaces(proc: &Path) -> bool {
    let absent = |found: io::Result<_>| found.is_err_and(|e| e.kind() == ErrorKind::NotFound);
    absent(proc.join("self/ns/time").symlink_metadata())
        && std::fs::read_dir(proc.join("self/ns"))
            .and_then(Iterator::collect::<io::Result<Vec<_>>>)
            .is_ok_and(|entries| {
                let of_time = |name: OsString| name.as_encoded_bytes().starts_with(b"time");
                !entries.is_empty() && !entries.iter().any(|entry| of_time(entry.file_name()))
            })
}

/// Whether each line of the kernel on the offsets of this time namespace, a clock with its seconds
/// and nanoseconds, says zero. Two time namespaces share the id of the boot and not the times of
/// its clocks.
fn no_offset(offsets: &str) -> bool {
    !offsets.trim().is_empty()
        && offsets.lines().all(|line| {
            let mut words = line.split_whitespace().skip(1);
            matches!(
                (words.next(), words.next(), words.next()),
                (Some("0"), Some("0"), None)
            )
        })
}

/// The id in the text of the kernel: 32 hexadecimal digits in groups.
fn parsed(text: &str) -> Option<BootId> {
    let digits: String = text.trim().chars().filter(|&c| c != '-').collect();
    if digits.len() != 32 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let id = BootId(u128::from_str_radix(&digits, 16).ok()?.to_be_bytes());
    Some(id).filter(|id| *id != BootId::NONE)
}

/// The time since the boot that no suspend and no correction of a time client moves. Linux adds the
/// length of a suspend to its boot-time clock, often from the battery clock, which can be wrong, and
/// a time client changes the speed of its monotonic clock. This one is off by the error of the
/// crystal alone.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn raw() -> Duration {
    duration(rustix::time::clock_gettime(
        rustix::time::ClockId::MonotonicRaw,
    ))
}

/// The time since the first reading of this process, by the clock of [`awake`]. No other run compares
/// it, because the id of the boot is random there.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) fn raw() -> Duration {
    awake()
}

/// The time since the first reading of this process, by `Instant`: on macOS `CLOCK_UPTIME_RAW`, which
/// counts no sleep.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn awake() -> Duration {
    static ORIGIN: OnceLock<std::time::Instant> = OnceLock::new();
    ORIGIN.get_or_init(std::time::Instant::now).elapsed()
}

/// Whether the boot-time clock of this build counts a suspend of the host. Where it does not, a
/// suspend reads as a step, and the clock holds.
pub const COUNTS_SUSPEND: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
));

/// The boot-time clock now.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn now() -> Duration {
    duration(rustix::time::clock_gettime(rustix::time::ClockId::Boottime))
}

/// The boot-time clock now.
#[cfg(target_vendor = "apple")]
pub(super) fn now() -> Duration {
    duration(rustix::time::clock_gettime(
        rustix::time::ClockId::Monotonic,
    ))
}

/// The boot-time clock now, for a host with no such clock.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
pub(super) fn now() -> Duration {
    awake()
}

/// A time of the kernel as a `Duration`. A negative field reads as 0, which these clocks never
/// give.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn duration(time: rustix::time::Timespec) -> Duration {
    let seconds = u64::try_from(time.tv_sec).unwrap_or(0);
    let nanos = u32::try_from(time.tv_nsec).unwrap_or(0).min(999_999_999);
    Duration::new(seconds, nanos)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Two readings in a row never go back, and a sleep moves the clock by at least its length.
    #[test]
    fn the_boot_clock_moves_forward() {
        let first = now();
        std::thread::sleep(Duration::from_millis(20));
        let second = now();
        assert!(
            second >= first + Duration::from_millis(20),
            "{first:?} then {second:?}"
        );
    }

    const ID: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n";
    const OCTETS: [u8; 16] = [
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1,
        0xf0,
    ];

    const ZERO: &str = "monotonic           0         0\nboottime            0         0\n";

    /// A `/proc` with this id of the boot, these offsets, and these namespaces of the process. With
    /// no namespaces it has no directory for them.
    fn proc(id: Option<&str>, offsets: Option<&str>, namespaces: &[&str]) -> tempfile::TempDir {
        let proc = tempfile::tempdir().unwrap();
        let random = proc.path().join("sys/kernel/random");
        std::fs::create_dir_all(&random).unwrap();
        std::fs::create_dir_all(proc.path().join("self")).unwrap();
        if let Some(id) = id {
            std::fs::write(random.join("boot_id"), id).unwrap();
        }
        if let Some(offsets) = offsets {
            std::fs::write(proc.path().join("self/timens_offsets"), offsets).unwrap();
        }
        for name in namespaces {
            std::fs::create_dir_all(proc.path().join("self/ns")).unwrap();
            // As the kernel makes it: the link names no file.
            let link = proc.path().join("self/ns").join(name);
            std::os::unix::fs::symlink(format!("{name}:[4026531834]"), link).unwrap();
        }
        proc
    }

    /// Whether the id of `proc` is a random one, another one each time.
    fn random(proc: &tempfile::TempDir) -> bool {
        let first = BootId::read(proc.path());
        first.to_bytes() != OCTETS && first != BootId::read(proc.path())
    }

    /// The id of the kernel is taken octet for octet, on a kernel with time namespaces, and on one
    /// that shows its other namespaces and none of time.
    #[test]
    fn the_id_of_the_kernel_names_the_boot() {
        for proc in [
            proc(Some(ID), Some(ZERO), &["mnt", "time"]),
            proc(Some(ID), Some(ZERO), &[]),
            proc(Some(ID), None, &["mnt"]),
        ] {
            assert_eq!(BootId::read(proc.path()).to_bytes(), OCTETS);
        }
    }

    /// An offset of a clock and an id that does not read each give a random id.
    #[test]
    fn clocks_that_are_not_those_of_the_host_give_a_random_id() {
        for offsets in [
            Some("monotonic 0 0\nboottime 86400 0\n"),
            Some("monotonic -5 0\nboottime 0 0\n"),
            Some("monotonic 0 7\nboottime 0 0\n"),
            Some("monotonic 0\n"),
            Some(""),
            None,
        ] {
            assert!(
                random(&proc(Some(ID), offsets, &["mnt", "time"])),
                "{offsets:?}"
            );
        }
        for text in [
            None,
            Some(""),
            Some("0f1e"),
            Some("+f1e2d3c4b5a69788796a5b4c3d2e1f0"),
            Some("00000000-0000-0000-0000-000000000000"),
        ] {
            assert!(random(&proc(text, Some(ZERO), &["mnt"])), "{text:?}");
        }
    }

    /// A read that fails proves no clock of the host. A link to itself fails to read with an error
    /// that is not "not found", for root too.
    #[test]
    fn a_read_that_fails_gives_a_random_id() {
        let looped = |path: std::path::PathBuf| std::os::unix::fs::symlink(&path, &path).unwrap();
        assert!(random(&proc(Some(ID), None, &[])), "no `ns` at all");

        let empty = proc(Some(ID), None, &[]);
        std::fs::create_dir(empty.path().join("self/ns")).unwrap();
        assert!(random(&empty), "an `ns` with no entry");

        let hidden = proc(Some(ID), None, &["mnt"]);
        looped(hidden.path().join("self/timens_offsets"));
        assert!(random(&hidden), "offsets that do not read");

        let closed = proc(Some(ID), None, &[]);
        looped(closed.path().join("self/ns"));
        assert!(random(&closed), "an `ns` that does not read");

        // A directory that lists its names and refuses each lookup. Root looks through it.
        use std::os::unix::fs::PermissionsExt;
        let refused = proc(Some(ID), None, &["mnt"]);
        let ns = refused.path().join("self/ns");
        let mode = |mode| std::fs::set_permissions(&ns, PermissionsExt::from_mode(mode)).unwrap();
        mode(0o444);
        let looked = ns.join("time").symlink_metadata().unwrap_err().kind();
        let is_random = random(&refused);
        mode(0o755);
        assert_eq!(is_random, looked != ErrorKind::NotFound, "{looked:?}");
    }

    /// A container hides its time namespace and starts again with clocks that are 8 days ahead. The
    /// wait counts nothing, with all of `ns` hidden and with one name of a time namespace left.
    #[test]
    fn hidden_clocks_add_nothing_to_a_wait_after_a_restart() {
        use super::super::{Evidence, Looked, Wait, WaitLook, Why};

        let day = Duration::from_secs(24 * 60 * 60);
        for names in [&[][..], &["mnt", "time_for_children"]] {
            let hidden = proc(Some(ID), None, names);
            let look = |raw| WaitLook::new(BootId::read(hidden.path()), raw, Ok(()));
            let row = Wait::begin(None, &look(day)).stored();
            let mut wait = Wait::from_stored(&row).unwrap();
            assert_eq!(
                wait.look(None, &look(9 * day), Evidence::Confirms),
                Looked::Nothing(Why::NoEndBefore),
                "{names:?}"
            );
        }
    }

    /// The id of a run stays, or a wait would count nothing inside one run.
    #[test]
    fn the_id_of_a_run_stays() {
        assert_eq!(BootId::of_this_run(), BootId::of_this_run());
    }

    /// No test can suspend the host or slew its clock, so this reads which clock `raw` names: on
    /// Linux and Android the raw one, and on macOS `Instant`, which is the clock without the sleep.
    #[test]
    fn a_wait_reads_a_clock_that_counts_no_suspend() {
        let source = include_str!("boot.rs");
        let (source, _) = source.split_once("mod tests {").unwrap();
        let bodies = |name: &str| -> Vec<String> {
            let head = format!("fn {name}() -> Duration {{\n");
            let bodies = source.split(&head).skip(1);
            bodies
                .map(|body| body.split_once("\n}").unwrap().0.to_owned())
                .collect()
        };
        let raw = bodies("raw");
        assert_eq!(raw.len(), 2);
        assert!(raw[0].contains("ClockId::MonotonicRaw"), "{raw:?}");
        assert_eq!(raw[1].trim(), "awake()");
        let awake = bodies("awake");
        assert_eq!(awake.len(), 1);
        assert!(awake[0].contains("Instant::now).elapsed()"), "{awake:?}");
        let first = super::raw();
        std::thread::sleep(Duration::from_millis(20));
        assert!(super::raw() >= first + Duration::from_millis(19));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_kernel_time_becomes_a_duration() {
        let time = |sec, nsec| rustix::time::Timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        };
        assert_eq!(duration(time(5, 7)), Duration::new(5, 7));
        assert_eq!(duration(time(-1, 7)), Duration::new(0, 7));
        assert_eq!(duration(time(3, -1)), Duration::new(3, 0));
    }
}
