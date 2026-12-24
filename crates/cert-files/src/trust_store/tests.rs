//! The tests of the bounded read of the trust store.
//!
//! The certificates are PEM sections of short hand-written bytes, since the read parses PEM and
//! judges no certificate: `cm9vdC1h` is the base64 of `root-a`. A test that can hang where a
//! protection breaks runs its body in a child process, which the parent kills past a deadline.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::*;

const ROOT_A: &str = "-----BEGIN CERTIFICATE-----\ncm9vdC1h\n-----END CERTIFICATE-----\n";
const ROOT_B: &str = "-----BEGIN CERTIFICATE-----\ncm9vdC1i\n-----END CERTIFICATE-----\n";
const ROOT_C: &str = "-----BEGIN CERTIFICATE-----\ncm9vdC1j\n-----END CERTIFICATE-----\n";
const ROOT_D: &str = "-----BEGIN CERTIFICATE-----\ncm9vdC1k\n-----END CERTIFICATE-----\n";
/// A section whose body is no base64.
const BROKEN: &str = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";

fn root(name: &str) -> CertificateDer<'static> {
    CertificateDer::from(name.as_bytes().to_vec())
}

fn limits() -> Limits {
    Limits::MACHINE
}

fn of_file(path: &Path) -> Source {
    Source::Files {
        file: Some(path.to_path_buf()),
        directories: Vec::new(),
    }
}

fn of_directories(directories: &[&Path]) -> Source {
    Source::Files {
        file: None,
        directories: directories.iter().map(|path| path.to_path_buf()).collect(),
    }
}

fn fifo(path: &Path) {
    // rustix has no `mknodat` on macOS, so the tool makes the FIFO.
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("mkfifo runs");
    assert!(made.success(), "mkfifo: {made}");
}

/// The words of a refused FIFO, written out once so each test names only its path.
fn refused_fifo(path: &Path) -> String {
    format!(
        "the trust store file {} is a FIFO, not a regular file, so it is not read",
        path.display()
    )
}

const CHILD: &str = "TADORU_TEST_TRUST_STORE_CHILD";
const DEADLINE: Duration = Duration::from_secs(60);

/// True in the test process once a child ran `test` and passed. False in the child, which then
/// runs the body. A child still running at the deadline is killed and reaped, and the test fails.
fn passed_in_a_child(test: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return false;
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("trust_store::tests::{test}"),
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > DEADLINE {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("{test} still ran after {DEADLINE:?}: the read waited");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert!(status.success(), "{test} failed in the child: {out}");
    // A filter that matched nothing passes too, so the child must have run the one test.
    assert!(out.contains("1 passed"), "{test} did not run: {out}");
    true
}

/// A regular file that becomes a FIFO between the look at its name and the open is refused by
/// the kind of the descriptor, and the open does not wait for a writer. Breaks: open without
/// `NONBLOCK` (the child hangs), or no check of the kind of the descriptor (an empty read, no
/// problem).
#[test]
fn a_file_that_turns_into_a_fifo_after_the_look_is_refused() {
    if passed_in_a_child("a_file_that_turns_into_a_fifo_after_the_look_is_refused") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, ROOT_A).unwrap();
    let mut swapped = false;
    let found = read_watched(&of_file(&bundle), limits(), &mut |step, path| {
        if step == Step::Checked && path == bundle {
            std::fs::remove_file(path).unwrap();
            fifo(path);
            swapped = true;
        }
    });
    assert!(swapped);
    let (certificates, problems) = found.into_parts();
    assert!(certificates.is_empty(), "{certificates:?}");
    assert_eq!(problems, vec![refused_fifo(&bundle)]);
}

/// The same through a link in a directory, as a hash link of `/etc/ssl/certs` is: the target
/// turns into a FIFO after the look, and the words name the link.
#[test]
fn a_link_whose_file_turns_into_a_fifo_is_refused() {
    if passed_in_a_child("a_link_whose_file_turns_into_a_fifo_is_refused") {
        return;
    }
    let store = tempfile::tempdir().unwrap();
    let real = store.path().join("real.pem");
    std::fs::write(&real, ROOT_A).unwrap();
    let certs = tempfile::tempdir().unwrap();
    let link = certs.path().join("1a2b3c4d.0");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut swapped = false;
    let found = read_watched(
        &of_directories(&[certs.path()]),
        limits(),
        &mut |step, path| {
            if step == Step::Checked && path == link {
                std::fs::remove_file(&real).unwrap();
                fifo(&real);
                swapped = true;
            }
        },
    );
    assert!(swapped);
    let (certificates, problems) = found.into_parts();
    assert!(certificates.is_empty(), "{certificates:?}");
    assert_eq!(problems, vec![refused_fifo(&link)]);
}

/// Only the descriptor is read: a file put in place of the name after the open is not what the
/// read gives. Break: read the name again after the check.
#[test]
fn the_open_file_is_read_and_not_the_name_again() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, ROOT_A).unwrap();
    let other = dir.path().join("other.pem");
    std::fs::write(&other, ROOT_B).unwrap();
    let mut swapped = false;
    let found = read_watched(&of_file(&bundle), limits(), &mut |step, path| {
        if step == Step::Opened && path == bundle {
            std::fs::rename(&other, path).unwrap();
            swapped = true;
        }
    });
    assert!(swapped);
    let (certificates, problems) = found.into_parts();
    assert_eq!(certificates, vec![root("root-a")]);
    assert!(problems.is_empty(), "{problems:?}");
}

/// A FIFO named by `SSL_CERT_FILE`, and a FIFO and a link to one in a directory, are refused by
/// name at once. A plain subdirectory and a dangling link are skipped without a word, and the
/// root beside them loads.
#[test]
fn a_fifo_and_a_link_to_one_are_refused_by_name() {
    if passed_in_a_child("a_fifo_and_a_link_to_one_are_refused_by_name") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let named = dir.path().join("named.pem");
    fifo(&named);
    let certs = dir.path().join("certs");
    std::fs::create_dir(&certs).unwrap();
    let pipe = certs.join("pipe.pem");
    fifo(&pipe);
    let link = certs.join("link.pem");
    std::os::unix::fs::symlink(&pipe, &link).unwrap();
    std::fs::write(certs.join("good.pem"), ROOT_A).unwrap();
    std::fs::create_dir(certs.join("sub")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("gone.pem"), certs.join("dangling.pem")).unwrap();

    let source = Source::Files {
        file: Some(named.clone()),
        directories: vec![certs],
    };
    let (certificates, mut problems) = read_from(&source, limits()).into_parts();
    assert_eq!(certificates, vec![root("root-a")]);
    problems.sort();
    let mut expected = vec![
        refused_fifo(&named),
        refused_fifo(&pipe),
        refused_fifo(&link),
    ];
    expected.sort();
    assert_eq!(problems, expected);
}

/// The probe of the review: `SSL_CERT_FILE` names a pipe through `/proc/self/fd` while its
/// writer stays open, so a read of it would wait for ever. It is refused at once.
#[cfg(target_os = "linux")]
#[test]
fn a_pipe_named_through_proc_is_refused() {
    use std::os::fd::AsRawFd as _;

    if passed_in_a_child("a_pipe_named_through_proc_is_refused") {
        return;
    }
    let (reader, _writer) = std::io::pipe().unwrap();
    let named = PathBuf::from(format!("/proc/self/fd/{}", reader.as_raw_fd()));
    let (certificates, problems) = read_from(&of_file(&named), limits()).into_parts();
    assert!(certificates.is_empty(), "{certificates:?}");
    assert_eq!(problems, vec![refused_fifo(&named)]);
}

/// A file of exactly the cap loads its root, and one byte under the file is refused by name.
#[test]
fn a_file_at_the_cap_is_read_and_one_past_it_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, ROOT_A).unwrap();
    let size = ROOT_A.len() as u64;

    let at = Limits {
        file_bytes: size,
        ..limits()
    };
    let (certificates, problems) = read_from(&of_file(&bundle), at).into_parts();
    assert_eq!(certificates, vec![root("root-a")]);
    assert!(problems.is_empty(), "{problems:?}");

    let under = Limits {
        file_bytes: size - 1,
        ..limits()
    };
    let (certificates, problems) = read_from(&of_file(&bundle), under).into_parts();
    assert!(certificates.is_empty(), "{certificates:?}");
    assert_eq!(
        problems,
        vec![format!(
            "the trust store file {} is larger than {} bytes, the most that one file of it holds, \
             so it is not read",
            bundle.display(),
            size - 1
        )]
    );
}

/// A whole read of exactly the total loads both roots. One byte less keeps the first root and
/// stops at the second file, by name.
#[test]
fn a_read_at_the_total_is_whole_and_one_past_it_stops() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, ROOT_A).unwrap();
    let certs = dir.path().join("certs");
    std::fs::create_dir(&certs).unwrap();
    let second = certs.join("b.pem");
    std::fs::write(&second, ROOT_B).unwrap();
    let source = Source::Files {
        file: Some(bundle),
        directories: vec![certs],
    };
    let total = (ROOT_A.len() + ROOT_B.len()) as u64;

    let at = Limits {
        read_bytes: total,
        ..limits()
    };
    let (certificates, problems) = read_from(&source, at).into_parts();
    assert_eq!(certificates, vec![root("root-a"), root("root-b")]);
    assert!(problems.is_empty(), "{problems:?}");

    let under = Limits {
        read_bytes: total - 1,
        ..limits()
    };
    let (certificates, problems) = read_from(&source, under).into_parts();
    assert_eq!(certificates, vec![root("root-a")]);
    assert_eq!(
        problems,
        vec![format!(
            "the read of the trust store stopped at {}: it passed {} bytes, the most one read \
             takes, so nothing after it is read",
            second.display(),
            total - 1
        )]
    );
}

/// Many empty files use no byte of the total, so the count of entries stops them. The root of
/// the file before them stays, and the directory after them is never read. The control, with
/// room for every entry, reads both roots.
#[test]
fn the_count_of_entries_stops_a_directory_of_empty_files() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, ROOT_A).unwrap();
    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    for at in 0..50 {
        std::fs::write(empty.join(format!("{at}.pem")), "").unwrap();
    }
    let after = dir.path().join("after");
    std::fs::create_dir(&after).unwrap();
    std::fs::write(after.join("b.pem"), ROOT_B).unwrap();
    let source = Source::Files {
        file: Some(bundle),
        directories: vec![empty, after],
    };

    let (certificates, problems) = read_from(&source, limits()).into_parts();
    assert_eq!(certificates, vec![root("root-a"), root("root-b")]);
    assert!(problems.is_empty(), "{problems:?}");

    let few = Limits {
        entries: 10,
        ..limits()
    };
    let (certificates, problems) = read_from(&source, few).into_parts();
    assert_eq!(certificates, vec![root("root-a")]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].starts_with("the read of the trust store stopped at ")
            && problems[0].ends_with(
                ": it passed 10 entries, the most one read looks at, so nothing after it is read"
            ),
        "{problems:?}"
    );
}

/// Twenty FIFOs list as many problems as the limit, and one line counts the rest.
#[test]
fn many_refusals_list_to_the_limit_and_count_the_rest() {
    if passed_in_a_child("many_refusals_list_to_the_limit_and_count_the_rest") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for at in 0..20 {
        fifo(&dir.path().join(format!("{at}.pem")));
    }
    let three = Limits {
        problems: 3,
        ..limits()
    };
    let (certificates, problems) = read_from(&of_directories(&[dir.path()]), three).into_parts();
    assert!(certificates.is_empty(), "{certificates:?}");
    assert_eq!(problems.len(), 4, "{problems:?}");
    for listed in &problems[..3] {
        assert!(listed.ends_with(" is a FIFO, not a regular file, so it is not read"));
    }
    assert_eq!(
        problems[3],
        "17 more problems of the trust store are not listed"
    );
}

/// Refusals past the cap and then a stop: the listed problems, the line that counts the rest, and
/// the line of the stop last. Eleven FIFOs are refused before the twelfth path
/// passes the count of entries.
#[test]
fn the_line_of_the_stop_comes_after_the_count_of_the_rest() {
    if passed_in_a_child("the_line_of_the_stop_comes_after_the_count_of_the_rest") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for at in 0..20 {
        fifo(&dir.path().join(format!("{at}.pem")));
    }
    let tight = Limits {
        problems: 3,
        entries: 12,
        ..limits()
    };
    let (certificates, problems) = read_from(&of_directories(&[dir.path()]), tight).into_parts();
    assert!(certificates.is_empty(), "{certificates:?}");
    assert_eq!(problems.len(), 5, "{problems:?}");
    for listed in &problems[..3] {
        assert!(listed.ends_with(" is a FIFO, not a regular file, so it is not read"));
    }
    assert_eq!(
        problems[3],
        "8 more problems of the trust store are not listed"
    );
    assert!(
        problems[4].ends_with(
            ": it passed 12 entries, the most one read looks at, so nothing after it is read"
        ),
        "{problems:?}"
    );
}

/// The cap of the problems is the one that the errors of the store of the platform go through
/// too: 20 errors with a limit of 3 list three and count seventeen.
#[test]
fn twenty_problems_with_a_limit_of_three_list_three() {
    let mut problems = Problems::new(3);
    for at in 0..20 {
        problems.push(format!("problem {at}"));
    }
    assert_eq!(
        problems.lines(),
        vec![
            String::from("problem 0"),
            String::from("problem 1"),
            String::from("problem 2"),
            String::from("17 more problems of the trust store are not listed"),
        ]
    );
}

/// A regular file of sysfs or procfs is refused by name and not read, since a read of one such as
/// `/sys/power/wakeup_count` can wait with no end. A link of `/proc/self/fd` to
/// an ordinary file still reads, since the descriptor names the file system of the file. Break:
/// no look at the file system, and both refusals turn into reads.
#[cfg(target_os = "linux")]
#[test]
fn a_file_of_a_kernel_file_system_is_refused_by_name() {
    use std::os::fd::AsRawFd as _;

    if passed_in_a_child("a_file_of_a_kernel_file_system_is_refused_by_name") {
        return;
    }
    let sysfs = Path::new("/sys/devices/system/cpu/online");
    let procfs = Path::new("/proc/self/status");
    for (path, system) in [(sysfs, "sysfs"), (procfs, "procfs")] {
        assert!(std::fs::metadata(path).unwrap().is_file(), "{path:?}");
        let (certificates, problems) = read_from(&of_file(path), limits()).into_parts();
        assert!(certificates.is_empty(), "{certificates:?}");
        assert_eq!(
            problems,
            vec![format!(
                "the trust store file {} is on {system}, a file system of the kernel, whose read \
                 can wait with no end, so it is not read",
                path.display()
            )]
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, ROOT_A).unwrap();
    let held = std::fs::File::open(&bundle).unwrap();
    let through = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
    let (certificates, problems) = read_from(&of_file(&through), limits()).into_parts();
    assert_eq!(certificates, vec![root("root-a")]);
    assert!(problems.is_empty(), "{problems:?}");
}

/// A file over the cap is charged the bytes read from it, so files over the cap use up the
/// total: three are refused, the fourth passes the total and the read stops. The root before them
/// stays.
#[test]
fn files_over_the_cap_use_up_the_total() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, ROOT_A).unwrap();
    let large = dir.path().join("large");
    std::fs::create_dir(&large).unwrap();
    for at in 0..10 {
        std::fs::write(large.join(format!("{at}.pem")), [b'x'; 200]).unwrap();
    }
    let source = Source::Files {
        file: Some(bundle),
        directories: vec![large],
    };
    // The cap holds the root and not a large file. Each refused file costs the cap and one byte,
    // and after three of them 10 bytes are left.
    let cap = ROOT_A.len() as u64 + 10;
    let total = ROOT_A.len() as u64 + 3 * (cap + 1) + 10;
    let tight = Limits {
        file_bytes: cap,
        read_bytes: total,
        ..limits()
    };
    let (certificates, problems) = read_from(&source, tight).into_parts();
    assert_eq!(certificates, vec![root("root-a")]);
    assert_eq!(problems.len(), 4, "{problems:?}");
    for refused in &problems[..3] {
        assert!(
            refused.contains(&format!(" is larger than {cap} bytes")),
            "{problems:?}"
        );
    }
    assert!(
        problems[3].contains(&format!("it passed {total} bytes, the most one read takes")),
        "{problems:?}"
    );
}

/// Two hard links to one file are read once, so the bytes of one file are enough for both
/// names. Break: no check of the identity of the descriptor, and the second name passes the
/// total.
#[test]
fn hard_links_are_read_once() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("root-c.pem");
    std::fs::write(&first, ROOT_C).unwrap();
    std::fs::hard_link(&first, dir.path().join("hard.pem")).unwrap();
    let one = Limits {
        read_bytes: ROOT_C.len() as u64,
        ..limits()
    };
    let (certificates, problems) = read_from(&of_directories(&[dir.path()]), one).into_parts();
    assert_eq!(certificates, vec![root("root-c")]);
    assert!(problems.is_empty(), "{problems:?}");
}

/// A tree as a distribution lays it out reads the same certificates as `rustls-native-certs`
/// reads from it: a bundle and a directory, a hash link, a hard link, a certificate in two files,
/// a plain subdirectory, a dangling link, and good sections around one that does not read. The
/// section that does not read is one problem, by name.
#[test]
fn a_tree_reads_as_rustls_native_certs_reads_it() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, format!("{ROOT_A}{ROOT_B}")).unwrap();
    let certs = dir.path().join("certs");
    std::fs::create_dir(&certs).unwrap();
    std::fs::write(certs.join("root-c.pem"), ROOT_C).unwrap();
    std::os::unix::fs::symlink("root-c.pem", certs.join("5c3a1f0e.0")).unwrap();
    std::fs::hard_link(certs.join("root-c.pem"), certs.join("hard.pem")).unwrap();
    std::fs::write(certs.join("again.pem"), ROOT_A).unwrap();
    let mixed = certs.join("mixed.pem");
    // `root-d` is in no other file, so it shows that the sections after a bad one still load.
    std::fs::write(&mixed, format!("{ROOT_B}{BROKEN}{ROOT_D}")).unwrap();
    std::fs::create_dir(certs.join("sub")).unwrap();
    std::os::unix::fs::symlink("gone.pem", certs.join("dangling.pem")).unwrap();
    std::fs::write(certs.join("README"), "not a certificate\n").unwrap();

    let source = Source::Files {
        file: Some(bundle.clone()),
        directories: vec![certs.clone()],
    };
    let (certificates, problems) = read_from(&source, limits()).into_parts();
    let expected = vec![
        root("root-a"),
        root("root-b"),
        root("root-c"),
        root("root-d"),
    ];
    assert_eq!(certificates, expected);
    let theirs = rustls_native_certs::load_certs_from_paths(Some(&bundle), Some(&certs));
    assert_eq!(theirs.certs, expected);
    assert_eq!(
        problems,
        vec![format!(
            "the trust store file {}: section 2 does not read: its body is not base64",
            mixed.display()
        )]
    );
    assert_eq!(theirs.errors.len(), 1, "{:?}", theirs.errors);
}

/// The body of a private key on its begin line, as a file named by mistake can hold it.
const SECRET: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";

/// A private key whose begin line holds its body is one problem with a fixed kind and the number
/// of its section. Neither the key nor the bytes of its line, as the parser prints them, are in
/// the words. The roots around it still load. Break: put the error of the
/// parser in the words.
#[test]
fn a_bad_line_of_a_private_key_is_named_without_its_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(
        &bundle,
        format!("{ROOT_A}-----BEGIN PRIVATE KEY-----{SECRET}\n{ROOT_B}"),
    )
    .unwrap();
    let (certificates, problems) = read_from(&of_file(&bundle), limits()).into_parts();
    assert_eq!(certificates, vec![root("root-a"), root("root-b")]);
    assert_eq!(
        problems,
        vec![format!(
            "the trust store file {}: section 2 does not read: its first line is not a whole \
             begin line",
            bundle.display()
        )]
    );
    // The parser shows a line as a list of its bytes: `M` is 77, `I` is 73.
    let said = problems.join("\n");
    assert!(
        !said.contains(SECRET) && !said.contains("77, 73, 73, 69"),
        "{said}"
    );
}

/// The store of the platform keeps the kind of a PEM error alone too, and the whole words of any other
/// error. Break: the words of `rustls-native-certs` for each error.
#[test]
fn a_pem_error_of_the_platform_store_is_named_without_its_bytes() {
    let of = |kind| rustls_native_certs::Error {
        context: "failed to read PEM from file",
        kind,
    };
    let line = format!("-----BEGIN PRIVATE KEY-----{SECRET}").into_bytes();
    let fault = rustls_pki_types::pem::Error::IllegalSectionStart { line };
    assert_eq!(
        platform_words(&of(rustls_native_certs::ErrorKind::Pem(fault))),
        "failed to read PEM from file: its first line is not a whole begin line"
    );
    let path = PathBuf::from("/bundle.pem");
    let inner = std::io::Error::other("a fault of the disk");
    assert_eq!(
        platform_words(&of(rustls_native_certs::ErrorKind::Io { inner, path })),
        "failed to read PEM from file: a fault of the disk at '/bundle.pem'"
    );
}

/// A file whose file system cannot be told is not read, and the words name it. Break: read the file
/// where the look fails.
#[test]
fn a_file_whose_file_system_cannot_be_told_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, ROOT_A).unwrap();
    let failing: Inspect = |_| Err(std::io::Error::other("refused by the test"));
    let found = read_inspected(&of_file(&bundle), limits(), &mut |_, _| {}, failing);
    let (certificates, problems) = found.into_parts();
    assert!(certificates.is_empty(), "{certificates:?}");
    assert_eq!(
        problems,
        vec![format!(
            "the trust store file {} is not read, because its file system cannot be told: \
             refused by the test",
            bundle.display()
        )]
    );
}

fn variables(file: Option<&str>, directory: Option<&str>) -> impl Fn(&str) -> Option<OsString> {
    let file = file.map(OsString::from);
    let directory = directory.map(OsString::from);
    move |name| match name {
        "SSL_CERT_FILE" => file.clone(),
        "SSL_CERT_DIR" => directory.clone(),
        other => panic!("asked for {other}"),
    }
}

/// The choice of `rustls-native-certs` 0.8.5: a set `SSL_CERT_FILE`, even an empty one, or an
/// `SSL_CERT_DIR` that names a directory once split, is the source, and the platform is not
/// asked. An empty `SSL_CERT_DIR`, or one of separators alone, leaves the platform. Break: choose
/// on whether `SSL_CERT_DIR` is set.
#[test]
fn the_variables_choose_the_source_as_rustls_native_certs_does() {
    let marker = Source::Files {
        file: Some(PathBuf::from("/probed/bundle.pem")),
        directories: vec![PathBuf::from("/probed/certs")],
    };
    let cases: [(Option<&str>, Option<&str>, Option<Source>); 8] = [
        (None, None, None),
        (None, Some(""), None),
        (None, Some(":"), None),
        (None, Some("::"), None),
        (
            Some(""),
            None,
            Some(Source::Files {
                file: Some(PathBuf::from("")),
                directories: Vec::new(),
            }),
        ),
        (
            None,
            Some("/a::/b"),
            Some(Source::Files {
                file: None,
                directories: vec![PathBuf::from("/a"), PathBuf::from("/b")],
            }),
        ),
        (
            Some("/f.pem"),
            Some("/d"),
            Some(Source::Files {
                file: Some(PathBuf::from("/f.pem")),
                directories: vec![PathBuf::from("/d")],
            }),
        ),
        (
            Some("/f.pem"),
            Some(":"),
            Some(Source::Files {
                file: Some(PathBuf::from("/f.pem")),
                directories: Vec::new(),
            }),
        ),
    ];
    for (file, directory, expected) in cases {
        let asked = Cell::new(false);
        let chosen = choose(variables(file, directory), || {
            asked.set(true);
            marker.clone()
        });
        match expected {
            None => {
                assert!(asked.get(), "{file:?} {directory:?}");
                assert_eq!(chosen, marker, "{file:?} {directory:?}");
            }
            Some(expected) => {
                assert!(!asked.get(), "{file:?} {directory:?}");
                assert_eq!(chosen, expected, "{file:?} {directory:?}");
            }
        }
    }
}

/// A file that `SSL_CERT_FILE` names and that is missing gives no certificate and names the file.
/// The roots of the platform do not come in its place.
#[test]
fn a_missing_named_file_finds_nothing_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.pem");
    let asked = Cell::new(false);
    let source = choose(variables(Some(missing.to_str().unwrap()), None), || {
        asked.set(true);
        of_directories(&[dir.path()])
    });
    assert!(!asked.get());
    let (certificates, problems) = read_from(&source, limits()).into_parts();
    assert!(certificates.is_empty(), "{certificates:?}");
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].starts_with(&format!(
            "the trust store file {} cannot be read: ",
            missing.display()
        )),
        "{problems:?}"
    );
}
