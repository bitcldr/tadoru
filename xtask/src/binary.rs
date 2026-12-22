//! `check-binary`: each binary is a 64-bit little-endian Linux program of its target, with the
//! glibc loader of that target, needs only the shared libraries of glibc and of the unwinder, and
//! needs no `GLIBC_` symbol version above 2.31. GNU `readelf` reads the ELF (executable and
//! linkable format) file, so the helper parses no binary format itself. Each section of the needs
//! is read whole, against the counts that readelf prints, and any line that is not as expected
//! fails the check, so another output format of `readelf` never passes.

use std::path::Path;

use crate::build::{Arch, GLIBC};
use crate::error::Error;
use crate::run::{self, Vars};

/// Checks the binaries of both targets under `dir`, before any archive holds them, and the version
/// line of the amd64 binary where this host can run it.
pub fn check(dir: &Path, version: &str, sha: &str) -> Result<(), Error> {
    for arch in Arch::ALL {
        let binary = arch.binary(dir);
        let path = binary.to_string_lossy();
        let args = [
            "--file-header",
            "--program-headers",
            "--dynamic",
            "--version-info",
            "--wide",
            &path,
        ];
        let text = run::output_with(dir, "readelf", &args, Vars::Add(&[("LC_ALL", "C")]))?;
        check_readelf(arch, &text)?;
    }
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        // `./target/...`: a path with a slash, so no PATH search finds another program.
        let binary = Arch::Amd64.binary(dir);
        let line = run::output(dir, &binary.to_string_lossy(), &["--version"])?;
        check_version_line(&line, version, sha)?;
        print!("{line}");
    } else {
        unchecked_line(std::env::var("GITHUB_ACTIONS").ok().as_deref())?;
        println!("this host cannot run the amd64 binary, so its --version line is not checked");
    }
    Ok(())
}

/// A release run on GitHub checks the version line: it runs on a host that runs the amd64 binary.
/// Only a run by hand on another host may skip it.
fn unchecked_line(actions: Option<&str>) -> Result<(), Error> {
    match actions {
        Some("true") => Err(Error::BinaryVersionUnchecked),
        _ => Ok(()),
    }
}

/// The start of a 64-bit Mach-O program (the executable format of macOS) of Apple silicon: the
/// magic, the CPU type `arm64`, the subtype of every arm64 machine, and the type of an executable
/// file, each 4 bytes in little-endian order.
pub const MACOS_HEADER: &[u8] = &[
    0xcf, 0xfa, 0xed, 0xfe, // the magic
    0x0c, 0x00, 0x00, 0x01, // the CPU type
    0x00, 0x00, 0x00, 0x00, // the CPU subtype
    0x02, 0x00, 0x00, 0x00, // an executable file
];

/// The binary of the macOS archive starts as a program of macOS on Apple silicon. The job that
/// builds it runs on macOS, and there it checks the rest with the tools of Apple. This check keeps
/// a binary of another target out of the archive.
pub fn check_macos(bytes: &[u8]) -> Result<(), Error> {
    if bytes.starts_with(MACOS_HEADER) {
        return Ok(());
    }
    let found = bytes.iter().take(MACOS_HEADER.len());
    Err(Error::MacosBinary {
        found: found.map(|byte| format!("{byte:02x}")).collect(),
    })
}

/// The shared libraries that a binary may need: glibc's, the unwinder of GCC, and the loader of
/// its target.
const LIBRARIES: [&str; 6] = [
    "libc.so.6",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libgcc_s.so.1",
];

/// What the `readelf` text of the binary of `arch` must say.
fn check_readelf(arch: Arch, text: &str) -> Result<(), Error> {
    let (machine, interpreter) = match arch {
        Arch::Amd64 => (
            "Advanced Micro Devices X86-64",
            "/lib64/ld-linux-x86-64.so.2",
        ),
        Arch::Arm64 => ("AArch64", "/lib/ld-linux-aarch64.so.1"),
    };
    // The block of the ELF header, up to its first empty line.
    let header = |key: &str| {
        text.lines()
            .skip_while(|line| *line != "ELF Header:")
            .skip(1)
            .take_while(|line| !line.is_empty())
            .find_map(|line| line.trim().strip_prefix(key)?.strip_prefix(':'))
            .map(str::trim)
    };
    let loader = text.lines().find_map(|line| {
        let rest = line
            .trim()
            .strip_prefix("[Requesting program interpreter: ")?;
        rest.strip_suffix(']')
    });
    let refused = |fact, found: Option<&str>, expected| Error::BinaryFact {
        arch: arch.name(),
        fact,
        found: found.unwrap_or("nothing").to_owned(),
        expected,
    };
    let exact = [
        ("class", "Class", "ELF64"),
        ("data", "Data", "2's complement, little endian"),
        ("machine", "Machine", machine),
    ];
    for (fact, key, expected) in exact {
        if header(key) != Some(expected) {
            return Err(refused(fact, header(key), expected));
        }
    }
    let kind = header("Type");
    if !kind.is_some_and(|kind| kind.starts_with("DYN ") || kind.starts_with("EXEC ")) {
        return Err(refused("type", kind, "DYN or EXEC"));
    }
    if loader != Some(interpreter) {
        return Err(refused("interpreter", loader, interpreter));
    }
    let unreadable = |why: String| Error::BinaryNeeds {
        arch: arch.name(),
        why,
    };
    let libraries = libraries(text).map_err(unreadable)?;
    let loader_name = interpreter.rsplit('/').next().unwrap_or(interpreter);
    if let Some(other) = libraries
        .iter()
        .find(|name| !LIBRARIES.contains(name) && **name != loader_name)
    {
        return Err(Error::BinaryLibrary {
            arch: arch.name(),
            name: (*other).to_owned(),
        });
    }
    if !libraries.contains(&"libc.so.6") {
        return Err(unreadable("it needs no libc.so.6".to_owned()));
    }
    let mut needs = versions(text).map_err(unreadable)?;
    needs.retain(|name| name.starts_with("GLIBC_"));
    if needs.is_empty() {
        return Err(Error::BinaryNoGlibc { arch: arch.name() });
    }
    needs.retain(|name| above(name, GLIBC));
    needs.sort_unstable();
    needs.dedup();
    if !needs.is_empty() {
        return Err(Error::BinaryGlibc {
            arch: arch.name(),
            needs: needs.join(", "),
            max: GLIBC,
        });
    }
    Ok(())
}

/// The lines of each section of `text` whose heading starts with `heading` and declares
/// `contains N entries:`, with N, up to the next empty line.
fn sections<'a>(text: &'a str, heading: &str) -> Result<Vec<(usize, Vec<&'a str>)>, String> {
    let mut found = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.by_ref().find(|line| line.starts_with(heading)) {
        let count = line
            .split_once(" contains ")
            .and_then(|(_, rest)| rest.split_once(' '))
            .filter(|(_, word)| ["entries:", "entry:"].contains(word))
            .and_then(|(count, _)| count.parse().ok())
            .ok_or_else(|| format!("the heading {line:?} declares no count"))?;
        let body = lines.by_ref().take_while(|line| !line.is_empty()).collect();
        found.push((count, body));
    }
    Ok(found)
}

/// The `NEEDED` libraries of the dynamic section, which must hold as many rows as it declares.
fn libraries(text: &str) -> Result<Vec<&str>, String> {
    let mut libraries = Vec::new();
    for (count, body) in sections(text, "Dynamic section at offset ")? {
        let rows = body.get(1..).unwrap_or_default();
        if !body
            .first()
            .is_some_and(|line| line.trim_start().starts_with("Tag "))
        {
            return Err("the dynamic section has no table".to_owned());
        }
        if rows.len() != count || rows.iter().any(|row| !row.trim_start().starts_with("0x")) {
            return Err(format!(
                "the dynamic section declares {count} rows and holds {rows:?}"
            ));
        }
        for row in rows.iter().filter(|row| row.contains("(NEEDED)")) {
            let name = row
                .split_once("Shared library: [")
                .and_then(|(_, rest)| rest.strip_suffix(']'))
                .ok_or_else(|| format!("the row {row:?} names no library"))?;
            libraries.push(name);
        }
    }
    Ok(libraries)
}

/// The symbol versions of every version needs section, each library and each version read in
/// full: a section holds the libraries it declares, a library the versions it declares, and
/// nothing else.
fn versions(text: &str) -> Result<Vec<&str>, String> {
    let mut versions = Vec::new();
    for (count, body) in sections(text, "Version needs section ")? {
        // Each record: an index, a colon, then fields that two spaces part.
        fn fields(line: &str) -> Vec<&str> {
            let rest = line.split_once(": ").map_or("", |(_, rest)| rest);
            rest.trim_start().split("  ").collect()
        }
        let mut lines = body.iter();
        if !lines
            .next()
            .is_some_and(|line| line.trim_start().starts_with("Addr: "))
        {
            return Err("a version needs section has no address line".to_owned());
        }
        for _ in 0..count {
            let line = lines.next().ok_or("a version needs section ends early")?;
            let cnt = match fields(line).as_slice() {
                [version, file, cnt]
                    if version.starts_with("Version: ") && file.starts_with("File: ") =>
                {
                    cnt.strip_prefix("Cnt: ").and_then(|cnt| cnt.parse().ok())
                }
                _ => None,
            };
            let cnt: usize = cnt.ok_or_else(|| format!("{line:?} is not a library"))?;
            for _ in 0..cnt {
                let line = lines
                    .next()
                    .ok_or("a library of a version needs section ends early")?;
                match fields(line).as_slice() {
                    [name, flags, version]
                        if flags.starts_with("Flags: ") && version.starts_with("Version: ") =>
                    {
                        let name = name
                            .strip_prefix("Name: ")
                            .ok_or_else(|| format!("{line:?} has no readable name"))?;
                        versions.push(name);
                    }
                    _ => return Err(format!("{line:?} is not a version")),
                }
            }
        }
        if let Some(line) = lines.next() {
            return Err(format!("{line:?} follows the declared libraries"));
        }
    }
    Ok(versions)
}

/// Whether the symbol version `name`, such as `GLIBC_2.2.5`, is above the glibc `max`. A name
/// that is not `GLIBC_` and numbers, such as `GLIBC_PRIVATE`, counts as above.
fn above(name: &str, max: &str) -> bool {
    let numbers = |text: &str| -> Option<Vec<u32>> {
        text.split('.').map(|part| part.parse().ok()).collect()
    };
    match (name.strip_prefix("GLIBC_").and_then(numbers), numbers(max)) {
        (Some(needed), Some(max)) => needed > max,
        _ => true,
    }
}

/// The `--version` line of the binary is the release version and the planned commit.
fn check_version_line(line: &str, version: &str, sha: &str) -> Result<(), Error> {
    let expected = format!("tadoru {version} ({sha})\n");
    if line != expected {
        return Err(Error::BinaryVersionLine {
            found: line.to_owned(),
            expected,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `readelf --file-header --program-headers --dynamic --version-info --wide` of a program of
    /// each target, built with `cargo zigbuild` for glibc 2.31: the output of llvm-readelf,
    /// converted by hand into the form that GNU readelf prints.
    const AMD64: &str = include_str!("../tests/readelf/amd64.txt");
    const ARM64: &str = include_str!("../tests/readelf/arm64.txt");

    fn refused(arch: Arch, text: &str) -> String {
        match check_readelf(arch, text) {
            Ok(()) => "passed".to_owned(),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn the_readelf_text_of_each_machine_passes_for_its_target_alone() {
        assert_eq!(refused(Arch::Amd64, AMD64), "passed");
        assert_eq!(refused(Arch::Arm64, ARM64), "passed");
        let amd64_as_arm64 = refused(Arch::Arm64, AMD64);
        assert!(
            amd64_as_arm64
                .contains("machine \"Advanced Micro Devices X86-64\", and it must be AArch64"),
            "{amd64_as_arm64}"
        );
        let arm64_as_amd64 = refused(Arch::Amd64, ARM64);
        assert!(
            arm64_as_amd64.contains("machine \"AArch64\""),
            "{arm64_as_amd64}"
        );
    }

    #[test]
    fn a_need_of_glibc_2_31_passes_and_of_2_34_is_refused() {
        for (arch, text) in [(Arch::Amd64, AMD64), (Arch::Arm64, ARM64)] {
            let need =
                |version: &str| text.replace("Name: GLIBC_2.30 ", &format!("Name: {version} "));
            assert_eq!(refused(arch, &need("GLIBC_2.31")), "passed");
            for version in ["GLIBC_2.34", "GLIBC_2.31.1", "GLIBC_PRIVATE"] {
                let why = refused(arch, &need(version));
                assert!(
                    why.contains(&format!("needs {version}, above glibc 2.31")),
                    "{why}"
                );
            }
        }
        // A version that only the table of symbols names is not a need.
        let listed = AMD64.replace("5 (GLIBC_2.30)", "5 (GLIBC_2.34)");
        assert_eq!(refused(Arch::Amd64, &listed), "passed");
        // A version of another library than glibc is not one of glibc.
        let last = "Name: GLIBC_2.2.5  Flags: none  Version: 7\n";
        let gcc = AMD64.replace("'.gnu.version_r' contains 4", "'.gnu.version_r' contains 5");
        let gcc = gcc.replace(
            last,
            &format!(
                "{last}  0x0040: Version: 1  File: libgcc_s.so.1  Cnt: 1\n  \
                 0x0100:   Name: GCC_4.2.0  Flags: none  Version: 14\n"
            ),
        );
        assert_ne!(gcc, AMD64);
        assert_eq!(refused(Arch::Amd64, &gcc), "passed");
    }

    #[test]
    fn a_static_program_another_loader_class_or_type_is_refused() {
        let cases = [
            (
                "Version needs section",
                "Version other section",
                "no GLIBC_ symbol version",
            ),
            (
                "/lib64/ld-linux-x86-64.so.2",
                "/lib/ld-musl-x86_64.so.1",
                "interpreter",
            ),
            ("ELF64", "ELF32", "class"),
            ("little endian", "big endian", "data"),
            ("DYN (Position", "REL (Position", "type \"REL"),
        ];
        for (from, to, why) in cases {
            let text = AMD64.replace(from, to);
            assert!(
                refused(Arch::Amd64, &text).contains(why),
                "{to}: {}",
                refused(Arch::Amd64, &text)
            );
        }
        let exec = AMD64.replace(
            "DYN (Position-Independent Executable file)",
            "EXEC (Executable file)",
        );
        assert_eq!(refused(Arch::Amd64, &exec), "passed");
        assert!(refused(Arch::Amd64, "").contains("class \"nothing\""));
    }

    #[test]
    fn a_later_version_needs_section_counts_too() {
        let later = format!(
            "{AMD64}\nVersion needs section '.gnu.version_r2' contains 1 entry:\n \
             Addr: 0x0000000000000b08  Offset: 0x00000b08  Link: 8 (.dynstr)\n  \
             000000: Version: 1  File: libc.so.6  Cnt: 1\n  \
             0x0010:   Name: GLIBC_2.34  Flags: none  Version: 15\n"
        );
        let why = refused(Arch::Amd64, &later);
        assert!(why.contains("needs GLIBC_2.34, above"), "{why}");
    }

    #[test]
    fn a_need_that_cannot_be_read_in_full_is_refused_beside_valid_ones() {
        let name = "  0x0090:   Name: GLIBC_2.18  Flags: none  Version: 10\n";
        let last = "  0x00f0:   Name: GLIBC_2.2.5  Flags: none  Version: 7\n";
        let cases = [
            (
                name,
                "  0x0090:   Name index: 4294967295  Flags: none  Version: 10\n",
                "has no readable name",
            ),
            (last, "", "ends early"),
            ("libc.so.6  Cnt: 8", "libc.so.6  Cnt: 9", "is not a version"),
            (
                "'.gnu.version_r' contains 4",
                "'.gnu.version_r' contains 3",
                "follows the declared",
            ),
            (name, &format!("{name}  <corrupt>\n"), "is not a version"),
            (
                "'.gnu.version_r' contains 4 entries",
                "'.gnu.version_r' contains entries",
                "no count",
            ),
            (
                "0x5d4d0 contains 27",
                "0x5d4d0 contains 28",
                "declares 28 rows",
            ),
            (
                "Shared library: [libdl.so.2]",
                "Shared library: libdl.so.2",
                "names no library",
            ),
        ];
        for (from, to, why) in cases {
            let text = AMD64.replace(from, to);
            assert_ne!(text, AMD64, "{from}");
            let found = refused(Arch::Amd64, &text);
            assert!(
                found.contains("cannot be read in full") && found.contains(why),
                "{to}: {found}"
            );
        }
    }

    #[test]
    fn a_shared_library_off_the_list_is_refused() {
        let need = |name: &str| AMD64.replace("[libdl.so.2]", &format!("[{name}]"));
        for name in ["libgcc_s.so.1", "libm.so.6", "librt.so.1"] {
            assert_eq!(refused(Arch::Amd64, &need(name)), "passed");
        }
        for name in ["libssl.so.3", "ld-linux-aarch64.so.1"] {
            let why = refused(Arch::Amd64, &need(name));
            assert!(
                why.contains(&format!("the shared library {name},")),
                "{why}"
            );
        }
        let no_libc = refused(Arch::Arm64, &ARM64.replace("[libc.so.6]", "[libm.so.6]"));
        assert!(no_libc.contains("needs no libc.so.6"), "{no_libc}");
    }

    #[test]
    fn a_release_run_on_github_never_skips_the_version_line() {
        assert!(matches!(
            unchecked_line(Some("true")),
            Err(Error::BinaryVersionUnchecked)
        ));
        assert!(unchecked_line(None).is_ok());
        assert!(unchecked_line(Some("false")).is_ok());
    }

    #[test]
    fn the_version_line_is_the_release_version_and_the_whole_commit() {
        let sha = "c1847881c1847881c1847881c1847881c1847881";
        let line = format!("tadoru 1.0.0-alpha.1 ({sha})\n");
        assert!(check_version_line(&line, "1.0.0-alpha.1", sha).is_ok());
        for other in [
            "tadoru 1.0.0 (c1847881c1847881c1847881c1847881c1847881)\n".to_owned(),
            "tadoru 1.0.0-alpha.1 (c1847881)\n".to_owned(),
            format!("tadoru 1.0.0-alpha.1 ({sha})"),
        ] {
            let refused = check_version_line(&other, "1.0.0-alpha.1", sha);
            assert!(
                matches!(refused, Err(Error::BinaryVersionLine { .. })),
                "{other}"
            );
        }
    }
}
