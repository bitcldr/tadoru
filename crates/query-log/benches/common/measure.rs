//! What a bench reads of the process from `/proc`: its threads, the time on the CPU of a thread,
//! the bytes that the block layer wrote for it, and the load of the machine.

use std::fs;

/// Each thread of the process: its id and its name, as `comm` cuts it to 15 bytes.
pub fn threads() -> Vec<(u32, String)> {
    let Ok(entries) = fs::read_dir("/proc/self/task") else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let tid = entry.file_name().to_str()?.parse().ok()?;
            let comm = fs::read_to_string(entry.path().join("comm")).ok()?;
            Some((tid, comm.trim().to_owned()))
        })
        .collect()
}

/// The time that the thread `tid` ran on the CPU, in nanoseconds, from its `schedstat`.
pub fn cpu_nanos(tid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/self/task/{tid}/schedstat")).ok()?;
    stat.split_whitespace().next()?.parse().ok()
}

/// The bytes that the block layer wrote for the process, less those that a truncate cancelled.
/// Zero on a file system in memory, such as tmpfs.
pub fn block_written() -> u64 {
    let io = fs::read_to_string("/proc/self/io").unwrap_or_default();
    let field = |name: &str| {
        io.lines()
            .find_map(|line| line.strip_prefix(name)?.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    field("write_bytes:").saturating_sub(field("cancelled_write_bytes:"))
}

/// The load of the machine over 1, 5 and 15 minutes.
pub fn load() -> String {
    let load = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    load.split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The processors of the machine.
pub fn processors() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
}
