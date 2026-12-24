//! The PEM files of the trust store of this machine, read with a bound.
//!
//! The paths are the ones `rustls-native-certs` 0.8.5 picks: `SSL_CERT_FILE` and `SSL_CERT_DIR`
//! where either names something, and else the bundle and the directories that `openssl-probe`
//! finds. The read is this module's own, because the crate opens a file by its path with no
//! check of its kind and reads it with no bound, so a FIFO in `SSL_CERT_FILE` stops the start of
//! the server. Here each file is opened without waiting, its kind and, on Linux,
//! its file system are read from the descriptor, and the read stops at a cap. A regular file of a
//! file system of the kernel, such as sysfs, is refused, because its read can wait whatever the
//! open said.
//!
//! This module reads certificates and judges none. The TLS clients and their checks stay with
//! the callers.
//!
//! On macOS and Windows with neither variable set, the store is the one of the platform, which
//! `rustls-native-certs` reads with its trust settings. That read opens no PEM file, and the
//! bounds here do not cover it, but the cap of its problems. Neither does a file system that a
//! process serves, such as FUSE, or a network mount that does not answer.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;

/// The variable that names one PEM file, as OpenSSL reads it.
const FILE_VARIABLE: &str = "SSL_CERT_FILE";

/// The variable that names the directories of PEM files, split as the platform splits a path list.
const DIRECTORY_VARIABLE: &str = "SSL_CERT_DIR";

/// Where the certificates of the trust store come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// One PEM file and the directories of PEM files.
    Files {
        file: Option<PathBuf>,
        directories: Vec<PathBuf>,
    },
    /// The store of the platform, on macOS and Windows. It is no file this module reads, and the
    /// bounds of [`Limits`] do not cover it but its problems. Linux and the other Unix systems
    /// have no such store, so the variant does not exist there.
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    Platform,
}

/// How much one read of the trust store takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes of one file. A file past it is refused by name.
    file_bytes: u64,
    /// The most bytes of one whole read, refused reads included. The read stops past it.
    read_bytes: u64,
    /// The most paths one read looks at: the file, each directory and each entry of one. The read
    /// stops past it.
    entries: usize,
    /// The most problems listed one by one. One line counts the rest.
    problems: usize,
}

impl Limits {
    /// The limits of the trust store of this machine.
    ///
    /// The bundle of Amazon Linux 2 is 334 kB, so 16 MiB is about 50 times that. A directory
    /// such as `/etc/ssl/certs` holds a few hundred entries, a link and a hash link for each
    /// root, so 10,000 leaves room many times over. The total keeps the memory and the time of a
    /// directory of large files to a bound.
    pub const MACHINE: Self = Self {
        file_bytes: 16 * 1024 * 1024,
        read_bytes: 64 * 1024 * 1024,
        entries: 10_000,
        problems: 16,
    };
}

/// What a read of the trust store found.
#[derive(Debug, Default)]
pub struct Found {
    certificates: Vec<CertificateDer<'static>>,
    problems: Vec<String>,
}

impl Found {
    /// The certificates, sorted and each once, and the problems. Each problem is one line that
    /// names its path, and there are at most [`Limits`] `problems` of them, a line that counts the
    /// rest, and a line that says where the read stopped.
    pub fn into_parts(self) -> (Vec<CertificateDer<'static>>, Vec<String>) {
        (self.certificates, self.problems)
    }
}

/// Read the trust store of this machine, with [`Limits::MACHINE`].
pub fn read() -> Found {
    let source = choose(|name| std::env::var_os(name), platform);
    read_from(&source, Limits::MACHINE)
}

/// Where the certificates come from, as `rustls-native-certs` 0.8.5 picks it.
///
/// `SSL_CERT_FILE` counts where it is set, even to nothing. `SSL_CERT_DIR` counts where it names
/// at least one directory, after a split by the separator of the platform and with the empty
/// parts dropped. Where neither counts, `platform` says. A file that is named and missing is
/// still the source, so the read finds no certificate rather than the store of the platform.
pub fn choose(var: impl Fn(&str) -> Option<OsString>, platform: impl FnOnce() -> Source) -> Source {
    let file = var(FILE_VARIABLE).map(PathBuf::from);
    let directories: Vec<PathBuf> = match var(DIRECTORY_VARIABLE) {
        Some(list) => std::env::split_paths(&list)
            .filter(|path| !path.as_os_str().is_empty())
            .collect(),
        None => Vec::new(),
    };
    if file.is_some() || !directories.is_empty() {
        Source::Files { file, directories }
    } else {
        platform()
    }
}

/// The bundle and the directories that `openssl-probe` finds. It only looks whether each exists.
#[cfg(all(unix, not(target_os = "macos")))]
fn platform() -> Source {
    let probed = openssl_probe::probe();
    Source::Files {
        file: probed.cert_file,
        directories: probed.cert_dir,
    }
}

/// The store of the platform.
#[cfg(not(all(unix, not(target_os = "macos"))))]
fn platform() -> Source {
    Source::Platform
}

/// Read the certificates of `source`, within `limits`.
pub fn read_from(source: &Source, limits: Limits) -> Found {
    read_watched(source, limits, &mut |_, _| {})
}

/// A point of the read of one file, where a test changes the file under its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The look at the name found a regular file, and nothing is open yet.
    Checked,
    /// The file is open, and its kind is not yet read from the descriptor.
    Opened,
}

/// The look at the file system of an open file: the name of a file system of the kernel, or
/// `None` for another, or the error of a look that failed.
type Inspect = fn(&std::fs::File) -> std::io::Result<Option<&'static str>>;

/// [`read_from`], with `watch` called at each [`Step`] of each file.
fn read_watched(source: &Source, limits: Limits, watch: &mut dyn FnMut(Step, &Path)) -> Found {
    read_inspected(source, limits, watch, kernel_file_system)
}

/// [`read_watched`], with `inspect` as the look at the file system, so a test can make it fail.
fn read_inspected(
    source: &Source,
    limits: Limits,
    watch: &mut dyn FnMut(Step, &Path),
    inspect: Inspect,
) -> Found {
    let (file, directories) = match source {
        Source::Files { file, directories } => (file, directories),
        #[cfg(not(all(unix, not(target_os = "macos"))))]
        Source::Platform => return read_platform(limits),
    };
    let mut reading = Reading {
        limits,
        watch,
        inspect,
        seen: HashSet::new(),
        entries: 0,
        bytes: 0,
        problems: Problems::new(limits.problems),
        certificates: Vec::new(),
    };
    if let Some(file) = file {
        reading.file(file);
    }
    for directory in directories {
        if reading.problems.stopped() {
            break;
        }
        reading.directory(directory);
    }
    reading.finish()
}

/// The store of the platform, which `rustls-native-certs` reads with its trust settings. Its
/// problems go through the same cap as those of the files.
#[cfg(not(all(unix, not(target_os = "macos"))))]
fn read_platform(limits: Limits) -> Found {
    let found = rustls_native_certs::load_native_certs();
    let mut problems = Problems::new(limits.problems);
    for error in &found.errors {
        problems.push(platform_words(error));
    }
    Found {
        certificates: found.certs,
        problems: problems.lines(),
    }
}

/// The words of a problem of `rustls-native-certs`. A PEM error keeps its kind alone, as for the files
/// above: `SSL_CERT_FILE` can name a private key, and the error holds a line of it.
#[cfg(any(test, not(all(unix, not(target_os = "macos")))))]
fn platform_words(error: &rustls_native_certs::Error) -> String {
    match &error.kind {
        rustls_native_certs::ErrorKind::Pem(fault) => {
            format!("{}: {}", error.context, pem_kind(fault))
        }
        _ => error.to_string(),
    }
}

/// The problems of one read: at most `cap` listed one by one, then one line that counts the
/// rest, then the one line that says where the read stopped, last.
#[derive(Debug)]
struct Problems {
    cap: usize,
    listed: Vec<String>,
    unlisted: usize,
    stop: Option<String>,
}

impl Problems {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            listed: Vec::new(),
            unlisted: 0,
            stop: None,
        }
    }

    fn push(&mut self, words: String) {
        if self.listed.len() < self.cap {
            self.listed.push(words);
        } else {
            self.unlisted += 1;
        }
    }

    /// Say where the read stopped. Only the first stop counts, since nothing is read after it.
    fn stop(&mut self, words: String) {
        if self.stop.is_none() {
            self.stop = Some(words);
        }
    }

    fn stopped(&self) -> bool {
        self.stop.is_some()
    }

    fn lines(mut self) -> Vec<String> {
        if self.unlisted > 0 {
            self.listed.push(format!(
                "{} more problems of the trust store are not listed",
                self.unlisted
            ));
        }
        self.listed.extend(self.stop);
        self.listed
    }
}

/// One read under way.
struct Reading<'a> {
    limits: Limits,
    watch: &'a mut dyn FnMut(Step, &Path),
    inspect: Inspect,
    /// The device and inode of each file read, so a file under two names is read once.
    seen: HashSet<(u64, u64)>,
    entries: usize,
    bytes: u64,
    problems: Problems,
    certificates: Vec<CertificateDer<'static>>,
}

impl Reading<'_> {
    /// The file that `SSL_CERT_FILE` or the probe names. Missing, or no regular file, it is a
    /// problem.
    fn file(&mut self, path: &Path) {
        if !self.visit(path) {
            return;
        }
        match std::fs::metadata(path) {
            Err(error) => self.problem(format!(
                "the trust store file {} cannot be read: {error}",
                path.display()
            )),
            Ok(named) if !named.is_file() => self.refuse(path, &named),
            Ok(_) => self.regular(path),
        }
    }

    /// Each entry of one directory. A plain directory and a dangling link are skipped, as
    /// `rustls-native-certs` skips them, and every other entry that is no regular file is
    /// refused.
    fn directory(&mut self, path: &Path) {
        if !self.visit(path) {
            return;
        }
        let entries = match std::fs::read_dir(path) {
            Ok(entries) => entries,
            Err(error) => {
                self.problem(format!(
                    "the trust store directory {} cannot be read: {error}",
                    path.display()
                ));
                return;
            }
        };
        for entry in entries {
            if self.problems.stopped() {
                return;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    self.problem(format!(
                        "the trust store directory {} cannot be listed: {error}",
                        path.display()
                    ));
                    continue;
                }
            };
            let named = entry.path();
            if !self.visit(&named) {
                return;
            }
            match std::fs::metadata(&named) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => self.problem(format!(
                    "the trust store file {} cannot be read: {error}",
                    named.display()
                )),
                Ok(kind) if kind.is_dir() => {}
                Ok(kind) if !kind.is_file() => self.refuse(&named, &kind),
                Ok(_) => self.regular(&named),
            }
        }
    }

    /// One file that the look at its name found regular. It is opened without waiting, its kind
    /// is read again from the descriptor, and only the descriptor is read.
    fn regular(&mut self, path: &Path) {
        (self.watch)(Step::Checked, path);
        let opened = match open(path) {
            Ok(opened) => opened,
            Err(error) => {
                self.problem(format!(
                    "the trust store file {} cannot be opened: {error}",
                    path.display()
                ));
                return;
            }
        };
        (self.watch)(Step::Opened, path);
        let held = match opened.metadata() {
            Ok(held) => held,
            Err(error) => {
                self.problem(format!(
                    "the trust store file {} cannot be read: {error}",
                    path.display()
                ));
                return;
            }
        };
        if !held.is_file() {
            self.refuse(path, &held);
            return;
        }
        match (self.inspect)(&opened) {
            Ok(None) => {}
            Ok(Some(system)) => {
                self.problem(format!(
                    "the trust store file {} is on {system}, a file system of the kernel, whose \
                     read can wait with no end, so it is not read",
                    path.display()
                ));
                return;
            }
            // A file whose file system cannot be told could be one of those, so it is not read
            // either.
            Err(error) => {
                self.problem(format!(
                    "the trust store file {} is not read, because its file system cannot be \
                     told: {error}",
                    path.display()
                ));
                return;
            }
        }
        if !self.seen.insert(identity(&held)) {
            return;
        }
        let left = self.limits.read_bytes.saturating_sub(self.bytes);
        let allowance = self.limits.file_bytes.min(left);
        let mut contents = Vec::new();
        let read = opened
            .take(allowance.saturating_add(1))
            .read_to_end(&mut contents);
        self.bytes = self.bytes.saturating_add(contents.len() as u64);
        if let Err(error) = read {
            self.problem(format!(
                "the trust store file {} cannot be read: {error}",
                path.display()
            ));
        } else if contents.len() as u64 > self.limits.file_bytes {
            self.problem(format!(
                "the trust store file {} is larger than {} bytes, the most that one file of it \
                 holds, so it is not read",
                path.display(),
                self.limits.file_bytes
            ));
        } else if self.bytes <= self.limits.read_bytes {
            self.certificates(path, &contents);
        }
        if self.bytes > self.limits.read_bytes {
            self.stop(
                path,
                &format!("{} bytes, the most one read takes", self.limits.read_bytes),
            );
        }
    }

    /// The certificates of one file, by the reader that `pem_file_iter` uses. A section that does
    /// not read is one problem, and the sections after it still load.
    ///
    /// The words of a problem are a fixed kind and the number of the section, and never the
    /// error of the parser: it can hold the bytes of the line, such as those of a private key
    /// in a file named by mistake, and the problems go to the log and to standard error.
    fn certificates(&mut self, path: &Path, contents: &[u8]) {
        for (at, section) in CertificateDer::pem_reader_iter(contents).enumerate() {
            match section {
                Ok(certificate) => self.certificates.push(certificate),
                Err(error) => self.problem(format!(
                    "the trust store file {}: section {} does not read: {}",
                    path.display(),
                    at + 1,
                    pem_kind(&error)
                )),
            }
        }
    }

    /// Count one more path, and stop past the limit. False where the read has stopped.
    fn visit(&mut self, path: &Path) -> bool {
        if self.problems.stopped() {
            return false;
        }
        self.entries += 1;
        if self.entries > self.limits.entries {
            self.stop(
                path,
                &format!(
                    "{} entries, the most one read looks at",
                    self.limits.entries
                ),
            );
            return false;
        }
        true
    }

    /// The problem of an entry that is no regular file.
    fn refuse(&mut self, path: &Path, kind: &std::fs::Metadata) {
        self.problem(format!(
            "the trust store file {} is {}, not a regular file, so it is not read",
            path.display(),
            kind_of(kind)
        ));
    }

    /// End the read at `path`, with the one line that says why. The certificates found so far
    /// stay.
    fn stop(&mut self, path: &Path, limit: &str) {
        self.problems.stop(format!(
            "the read of the trust store stopped at {}: it passed {limit}, so nothing after it \
             is read",
            path.display()
        ));
    }

    fn problem(&mut self, words: String) {
        self.problems.push(words);
    }

    fn finish(mut self) -> Found {
        // By their bytes, as `rustls-native-certs` sorts them.
        self.certificates
            .sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
        self.certificates.dedup();
        Found {
            certificates: self.certificates,
            problems: self.problems.lines(),
        }
    }
}

/// The kind of a PEM error in fixed words, with nothing of the file in them.
fn pem_kind(error: &rustls_pki_types::pem::Error) -> &'static str {
    use rustls_pki_types::pem::Error;
    match error {
        Error::MissingSectionEnd { .. } => "it has no end line",
        Error::IllegalSectionStart { .. } => "its first line is not a whole begin line",
        Error::Base64Decode(_) => "its body is not base64",
        Error::SectionTooLarge => "it is too large",
        _ => "it does not parse",
    }
}

/// Open `path` for reading, following a link, without waiting on a FIFO and without taking a
/// terminal as the controlling one.
#[cfg(unix)]
fn open(path: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};

    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(std::io::Error::from)
}

/// Where the flags do not exist. Nothing ships on such a platform.
#[cfg(not(unix))]
fn open(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// The name of the file system of the kernel that holds `opened`, where it is one. A regular
/// file there can be anything the kernel makes it: a read of `/sys/power/wakeup_count` waits for
/// the wakeup events to end, whatever `O_NONBLOCK` says. The descriptor is
/// asked, so a link such as `/proc/self/fd/3` to an ordinary file still reads.
///
/// The magic numbers are those of `linux/magic.h`. A file system that a process serves, such as
/// FUSE, or a network mount, is not judged here.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn kernel_file_system(opened: &std::fs::File) -> std::io::Result<Option<&'static str>> {
    const SYSTEMS: [(u32, &str); 18] = [
        (0x0000_9fa0, "procfs"),
        (0x6265_6572, "sysfs"),
        (0x6462_6720, "debugfs"),
        (0x7472_6163, "tracefs"),
        (0x7363_6673, "securityfs"),
        (0x0027_e0eb, "cgroupfs"),
        (0x6367_7270, "cgroup2fs"),
        (0x6265_6570, "configfs"),
        (0x6165_676c, "pstore"),
        (0xde5e_81e4, "efivarfs"),
        (0xcafe_4a11, "bpffs"),
        (0x6573_5543, "fusectl"),
        (0x4249_4e4d, "binfmt_misc"),
        (0xf97c_ff8c, "selinuxfs"),
        (0x4341_5d53, "smackfs"),
        (0x6759_6969, "rpc_pipefs"),
        (0x6e66_7364, "nfsd"),
        (0x1980_0202, "mqueue"),
    ];
    let held = rustix::fs::fstatfs(opened)?;
    // `f_type` is signed on some targets, and the magic is its low 32 bits.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let magic = held.f_type as u32;
    Ok(SYSTEMS
        .iter()
        .find(|(number, _)| *number == magic)
        .map(|(_, name)| *name))
}

/// Elsewhere the kernel has no such file system that this build knows.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn kernel_file_system(_: &std::fs::File) -> std::io::Result<Option<&'static str>> {
    Ok(None)
}

#[cfg(unix)]
fn identity(held: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    (held.dev(), held.ino())
}

/// No identity, so every name is read, as `rustls-native-certs` reads it there.
#[cfg(not(unix))]
fn identity(_: &std::fs::Metadata) -> (u64, u64) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    (0, NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

/// The kind of an entry that is no regular file, in words.
fn kind_of(kind: &std::fs::Metadata) -> &'static str {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let kind = kind.file_type();
        if kind.is_fifo() {
            return "a FIFO";
        }
        if kind.is_socket() {
            return "a socket";
        }
        if kind.is_char_device() {
            return "a character device";
        }
        if kind.is_block_device() {
            return "a block device";
        }
    }
    if kind.is_dir() {
        return "a directory";
    }
    "something else"
}

#[cfg(all(test, unix))]
mod tests;
