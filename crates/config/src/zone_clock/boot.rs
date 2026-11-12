//! The boot-time clock of the host: a clock that never steps and that counts a suspend.
//!
//! Linux gives `CLOCK_BOOTTIME`. On macOS `CLOCK_MONOTONIC` counts sleep too, while `Instant`
//! reads `CLOCK_UPTIME_RAW` there, which does not. Any other host falls back to `Instant`, and
//! there a suspend reads as a step of the wall clock (ADR-156 point 9).

use std::time::Duration;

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

/// The boot-time clock now: the time since the first reading of this process.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
pub(super) fn now() -> Duration {
    static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    ORIGIN.get_or_init(std::time::Instant::now).elapsed()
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
