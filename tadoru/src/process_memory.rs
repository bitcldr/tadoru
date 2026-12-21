//! The resident memory of the process, as the gauge `process_resident_memory_bytes`.
//!
//! The memory that the server accounts for, such as the cache and the blocklists, leaves out what
//! the allocator keeps after a free. The resident size is what the machine pays, so a gap between
//! the two shows on the metrics endpoint with no debugger.

use metrics::gauge;

/// The resident memory of the process, in bytes. The name is the one that Prometheus clients give
/// it, so a dashboard made for another process reads it as it is.
pub(crate) const RESIDENT_BYTES: &str = "process_resident_memory_bytes";

/// Publish the resident memory of the process every ten seconds, on Linux. Elsewhere the file it
/// reads is not there, so no sample is written and the series does not show.
pub(crate) fn report(runtime: &tokio::runtime::Handle) {
    runtime.spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            every.tick().await;
            if let Some(bytes) = resident_bytes() {
                #[allow(clippy::cast_precision_loss)]
                gauge!(RESIDENT_BYTES).set(bytes as f64);
            }
        }
    });
}

/// The resident memory of this process, from `/proc/self/status`, where the file is there.
fn resident_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    vm_rss(&status)
}

/// The bytes of the `VmRSS` line of a `status` file of procfs, which gives them in kibibytes.
fn vm_rss(status: &str) -> Option<u64> {
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?;
    let kib = line.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?;
    kib.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `VmRSS` line gives the bytes, and the lines around it change nothing. Breaks: the
    /// kibibytes taken as bytes; the first number of the file taken; `VmHWM` taken.
    #[test]
    fn the_resident_size_comes_from_the_vm_rss_line() {
        let status =
            "Name:\ttadoru\nVmHWM:\t  839344 kB\nVmRSS:\t  677968 kB\nRssAnon:\t  640000 kB\n";
        assert_eq!(vm_rss(status), Some(677_968 * 1024));
    }

    /// A file with no `VmRSS` line, or one with a value that is not kibibytes, gives no size, so
    /// no sample is written. Breaks: a zero written for a line that is not there.
    #[test]
    fn a_status_with_no_readable_vm_rss_gives_nothing() {
        assert_eq!(vm_rss("Name:\ttadoru\nVmHWM:\t  839344 kB\n"), None);
        assert_eq!(vm_rss("VmRSS:\t  839344 MB\n"), None);
        assert_eq!(vm_rss("VmRSS:\t  many kB\n"), None);
    }

    /// On Linux, the process reads a size of its own above zero.
    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_reads_its_own_resident_size() {
        assert!(resident_bytes().is_some_and(|bytes| bytes > 0));
    }
}
