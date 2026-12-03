//! The proof that the process on the socket holds the claim of the state root: an exclusive
//! `flock` of its `owner.lock`, as the kernel lists it.
//!
//! The pid comes from the kernel's word on the socket. The kernel lists the locks of a descriptor
//! in `/proc/<pid>/fdinfo/<fd>`, and every `flock` of the system in `/proc/locks`, each with the
//! pid, the device and the inode of its file. A lock line counts only where it is `FLOCK`,
//! `ADVISORY` and `WRITE`.
//!
//! By the descriptors, the descriptor must name the pinned `owner.lock`, by the device and the
//! inode of its `stat`, before and after the read of its `fdinfo`, and the lock line and an `ino:`
//! line of that `fdinfo` must name its inode. The device of the line is not compared there: the
//! kernel prints the device of the file system, and `stat` on btrfs gives the device of the
//! subvolume. So a descriptor that the peer swaps for one of another file between the reads proves
//! nothing.
//!
//! `/proc/<pid>/fd` of a process that is not dumpable, such as a server whose binary carries file
//! capabilities, belongs to root, and the user of the server cannot read it. There the proof reads
//! `/proc/locks`, which every user reads, for a line of the peer's pid.
//!
//! The pid of the socket is a pid of the pid namespace of this command, so the `/proc` that is
//! read must be of that namespace too: `/proc/self` must name this process.

// Where no `/proc` shows the locks of a process, only the refusal of [`holds_flock`] runs, and the
// reader of the lines is left to the tests.
#![cfg_attr(
    not(any(target_os = "linux", target_os = "android")),
    allow(dead_code, unused_imports)
)]

use rustix::fs::{AtFlags, Mode, OFlags};

/// A file, by its device and its inode, as `stat` gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Identity {
    device: u64,
    inode: u64,
}

impl Identity {
    /// The identity of the file of `stat`.
    #[allow(
        clippy::unnecessary_cast,
        reason = "the types differ between platforms"
    )]
    pub(super) fn of(stat: &rustix::fs::Stat) -> Self {
        Self {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
        }
    }

    /// The major and the minor number of the device, as a lock line prints them.
    fn numbers(self) -> (u32, u32) {
        #[allow(
            clippy::useless_conversion,
            reason = "the type of a device differs between platforms"
        )]
        let device = rustix::fs::Dev::try_from(self.device).unwrap_or_default();
        (rustix::fs::major(device), rustix::fs::minor(device))
    }
}

/// An exclusive `flock` that a lock line of the kernel names: its pid, and the device and the
/// inode of its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LockLine {
    pid: i32,
    major: u32,
    minor: u32,
    inode: u64,
}

/// What a lock line says of the file of the claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Match {
    /// It names that file.
    Same,
    /// It names the inode of that file on another device: the device of `stat` is not the device
    /// that the kernel prints, as on btrfs, so no line can prove the claim here.
    OtherDevice,
    /// It names another file.
    Other,
}

impl LockLine {
    /// The exclusive `flock` of `line`, a line of `/proc/locks` or what follows `lock:` in a line of
    /// `fdinfo`: `1: FLOCK  ADVISORY  WRITE 1234 08:01:5678 0 EOF`. A waiter's line holds `->`
    /// in place of `FLOCK`, a lock of `fcntl` says `POSIX` or `OFDLCK`, and a shared one `READ`.
    pub(super) fn read(line: &str) -> Option<Self> {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.get(1..4) != Some(&["FLOCK", "ADVISORY", "WRITE"][..]) {
            return None;
        }
        let pid = words.get(4)?.parse().ok()?;
        let mut parts = words.get(5)?.split(':');
        let major = u32::from_str_radix(parts.next()?, 16).ok()?;
        let minor = u32::from_str_radix(parts.next()?, 16).ok()?;
        let inode = parts.next()?.parse().ok()?;
        match parts.next() {
            Some(_) => None,
            None => Some(Self {
                pid,
                major,
                minor,
                inode,
            }),
        }
    }

    /// Whether this names the inode of `lock`, on whatever device.
    pub(super) fn names_inode(self, lock: Identity) -> bool {
        self.inode == lock.inode
    }

    /// Whether this names the file of `lock`.
    pub(super) fn names(self, lock: Identity) -> Match {
        match (
            self.inode == lock.inode,
            (self.major, self.minor) == lock.numbers(),
        ) {
            (true, true) => Match::Same,
            (true, false) => Match::OtherDevice,
            (false, _) => Match::Other,
        }
    }
}

/// The refusal of a lock line that names the inode of the claim on another device.
fn other_device(lock: Identity) -> String {
    let (major, minor) = lock.numbers();
    format!(
        "the kernel lists the lock of the state root on another device than {major:x}:{minor:x}, \
         which `stat` gives for it, as on btrfs, so the server that holds it cannot be proven. Stop \
         the server, then run this again"
    )
}

/// Why a part of `/proc` did not read.
enum Unread {
    /// The kernel refused this user, as for a process that is not dumpable.
    Denied(String),
    /// Any other failure, with its words.
    Failed(String),
}

/// What a test runs after the look at a descriptor ([`AFTER_THE_LOOK`]).
#[cfg(test)]
pub(super) type Hook = Box<dyn FnMut(&str)>;

/// What a test makes of the text of a `fdinfo` ([`FDINFO_TEXT`]).
#[cfg(test)]
pub(super) type Rewrite = Box<dyn FnMut(String) -> String>;

#[cfg(test)]
thread_local! {
    /// Where a test set it, what `/proc/self` names in place of the real link.
    pub(super) static PROC_SELF: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
    /// Where a test set it, run with the number of a descriptor of the file of the claim, after the
    /// look at what the descriptor names and before the read of its locks.
    pub(super) static AFTER_THE_LOOK: std::cell::RefCell<Option<Hook>> =
        std::cell::RefCell::new(None);
    /// Where a test set it, run with that number after the read of its locks and before the second
    /// look at what it names.
    pub(super) static AFTER_THE_READ: std::cell::RefCell<Option<Hook>> =
        std::cell::RefCell::new(None);
    /// Where a test set it, what the read of a `fdinfo` gives in place of the text it read.
    pub(super) static FDINFO_TEXT: std::cell::RefCell<Option<Rewrite>> =
        std::cell::RefCell::new(None);
}

/// Whether the process `pid` holds an exclusive `flock` of the file of `lock`, as the kernel lists
/// it. A `/proc` that does not read, or that is of another pid namespace, is an error, and the
/// command refuses.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn holds_flock(pid: i32, lock: Identity) -> Result<bool, String> {
    same_namespace()?;
    match by_descriptors(pid, lock) {
        Ok(found) => Ok(found),
        Err(Unread::Denied(words)) => by_lock_table(pid, lock, &words),
        Err(Unread::Failed(words)) => Err(words),
    }
}

/// [`holds_flock`] where no `/proc` shows the locks of a process, as on macOS: an error, so the
/// command refuses.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) fn holds_flock(_: i32, _: Identity) -> Result<bool, String> {
    Err(String::from(
        "this system shows no way to see which process holds the lock of the state root, so the \
         command does not reach a running server here. Stop the server, then run this again",
    ))
}

/// Refuse a `/proc` whose `self` does not name this process: a `/proc` of another pid namespace,
/// where the pid of the socket can name another process.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn same_namespace() -> Result<(), String> {
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let named = proc_self()?;
    match named == me.to_string() {
        true => Ok(()),
        false => Err(format!(
            "/proc/self names process {named}, and this command is process {me}, so the /proc of \
             this command is of another pid namespace, and the process on the socket cannot be \
             found in it. Run the command in the pid namespace of the server, with a /proc of that \
             namespace"
        )),
    }
}

/// What `/proc/self` names: the pid of this process in the namespace of that `/proc`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn proc_self() -> Result<String, String> {
    #[cfg(test)]
    if let Some(named) = PROC_SELF.with(|named| named.borrow().clone()) {
        return Ok(named);
    }
    rustix::fs::readlink("/proc/self", Vec::new())
        .map(|named| named.to_string_lossy().into_owned())
        .map_err(|errno| {
            format!(
                "/proc/self does not read ({}), so the process on the socket cannot be found. Run \
                 the command where /proc is mounted",
                std::io::Error::from(errno)
            )
        })
}

/// The proof by the descriptors of `pid`: one names the file of `lock`, and its `fdinfo` lists an
/// exclusive `flock` of that file.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn by_descriptors(pid: i32, lock: Identity) -> Result<bool, Unread> {
    let listed = format!("/proc/{pid}/fd");
    let unread = |what: &str, error: std::io::Error| {
        let words = format!(
            "{what} of the process on the socket, process {pid}, does not read ({error}), so \
             whether it holds the lock of the state root is not known. Run this as the user of the \
             server or as root, on a /proc that shows that process"
        );
        match error.raw_os_error() {
            Some(code)
                if code == rustix::io::Errno::ACCESS.raw_os_error()
                    || code == rustix::io::Errno::PERM.raw_os_error() =>
            {
                Unread::Denied(words)
            }
            _ => Unread::Failed(words),
        }
    };
    let directory = rustix::fs::open(
        listed.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| unread(&listed, errno.into()))?;
    let entries =
        rustix::fs::Dir::read_from(&directory).map_err(|errno| unread(&listed, errno.into()))?;
    for entry in entries {
        let entry = entry.map_err(|errno| unread(&listed, errno.into()))?;
        let Some(number) = entry
            .file_name()
            .to_str()
            .ok()
            .filter(|name| !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit()))
        else {
            continue;
        };
        // What the descriptor names, as the identity of the pinned file or not.
        let names_the_lock = || match rustix::fs::statat(&directory, number, AtFlags::empty()) {
            Ok(open) => Ok(Identity::of(&open) == lock),
            // A descriptor that closed between the listing and the look.
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(errno) => Err(unread(&format!("{listed}/{number}"), errno.into())),
        };
        if !names_the_lock()? {
            continue;
        }
        #[cfg(test)]
        hook(&AFTER_THE_LOOK, number);
        let info = format!("/proc/{pid}/fdinfo/{number}");
        let text = match std::fs::read_to_string(&info) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(unread(&info, error)),
        };
        #[cfg(test)]
        let text = FDINFO_TEXT.with(|rewrite| match rewrite.borrow_mut().as_mut() {
            Some(rewrite) => rewrite(text),
            None => text,
        });
        #[cfg(test)]
        hook(&AFTER_THE_READ, number);
        // The descriptor named the file before the read and names it after, so the text is of that
        // file, unless the peer swapped it away and back between the two looks.
        if !names_the_lock()? {
            continue;
        }
        match inode_line(&text) {
            InodeLine::Absent => {}
            InodeLine::Of(inode) if inode == lock.inode => {}
            InodeLine::Of(_) => continue,
            InodeLine::Unread => {
                return Err(Unread::Failed(format!(
                    "{info} holds an `ino:` line that does not read, or two that differ, so \
                     whether the process on the socket, process {pid}, holds the lock of the state \
                     root is not known"
                )));
            }
        }
        let locked = text
            .lines()
            .filter_map(|line| line.strip_prefix("lock:"))
            .filter_map(LockLine::read)
            .any(|found| found.names_inode(lock));
        if locked {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What the `ino:` lines of a `fdinfo` say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InodeLine {
    /// None: a kernel that prints no such line.
    Absent,
    /// The inode that each of them names.
    Of(u64),
    /// One that does not read as an inode, or two that name two inodes.
    Unread,
}

/// The `ino:` lines of `text`, a `fdinfo`.
pub(super) fn inode_line(text: &str) -> InodeLine {
    let mut found = InodeLine::Absent;
    for line in text.lines().filter_map(|line| line.strip_prefix("ino:")) {
        found = match (found, line.trim().parse::<u64>()) {
            (InodeLine::Absent, Ok(inode)) => InodeLine::Of(inode),
            (InodeLine::Of(seen), Ok(inode)) if seen == inode => found,
            _ => return InodeLine::Unread,
        };
    }
    found
}

/// Run the hook of a test in `slot` with the number of a descriptor.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
fn hook(slot: &'static std::thread::LocalKey<std::cell::RefCell<Option<Hook>>>, number: &str) {
    slot.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(number);
        }
    });
}

/// The proof by `/proc/locks`, for a process whose descriptors this user cannot read: a line of an
/// exclusive `flock` of the file of `lock` whose pid is `pid`, the process that took it. `denied`
/// is the refusal of the descriptors, which an error repeats.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn by_lock_table(pid: i32, lock: Identity, denied: &str) -> Result<bool, String> {
    let table = std::fs::read_to_string("/proc/locks")
        .map_err(|error| format!("{denied}. /proc/locks does not read either ({error})"))?;
    for line in table.lines() {
        match LockLine::read(line) {
            Some(found) if found.pid == pid => match found.names(lock) {
                Match::Same => return Ok(true),
                Match::OtherDevice => return Err(other_device(lock)),
                Match::Other => {}
            },
            _ => {}
        }
    }
    Ok(false)
}
