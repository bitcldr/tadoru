//! With the feature `embed`, checks the console that `just build-console` built and writes `files.rs`
//! into `OUT_DIR` (`docs/10-web-console/01-console-listener.md`, ADR-351). Without it, it prints
//! one line and reads nothing, so a plain build never depends on the console. It runs
//! `src/check.rs` and `src/walk.rs`, the files that the tests of the crate test. It starts no
//! program: the console is built before cargo runs, never by this script.

#[allow(dead_code)]
#[path = "src/check.rs"]
mod check;
#[allow(dead_code)]
#[path = "src/walk.rs"]
mod walk;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use check::Refusal;

fn main() -> ExitCode {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_FEATURE_EMBED").is_none() {
        return ExitCode::SUCCESS;
    }
    println!("cargo:rerun-if-env-changed=TADORU_CONSOLE_DIR");
    match embed() {
        Ok(()) => ExitCode::SUCCESS,
        Err(line) => {
            eprintln!("{line}");
            ExitCode::FAILURE
        }
    }
}

/// Embeds the console. A refusal past the choice of the root names the root (`walk::in_root`).
fn embed() -> Result<(), String> {
    let manifest = cargo_dir("CARGO_MANIFEST_DIR").map_err(|refusal| refusal.to_string())?;
    let root = walk::console_dir(&manifest, std::env::var_os("TADORU_CONSOLE_DIR"))
        .map_err(|refusal| refusal.to_string())?;
    // Cargo scans a directory whole, so each new build of the console runs this script again.
    println!("cargo:rerun-if-changed={}", root.display());
    embed_from(&root).map_err(|refusal| walk::in_root(&root, &refusal))
}

fn embed_from(root: &Path) -> Result<(), Refusal> {
    let files = walk::read(walk::list(root)?)?;
    let files: Vec<(&[u8], &[u8])> = files
        .iter()
        .map(|(path, body)| (path.as_slice(), body.as_slice()))
        .collect();
    let checked = check::check(&files)?;

    let bytes: usize = checked.files.iter().map(|file| file.body.len()).sum();
    println!(
        "cargo:warning=the console in {:?} holds {} files of {bytes} bytes, digest {}. The \
         content security policy is {} bytes",
        root.to_string_lossy(),
        checked.files.len(),
        &walk::hex(&checked.digest)[..16],
        checked.policy.as_str().len(),
    );
    if checked.policy.warns() {
        println!(
            "cargo:warning=the content security policy is past 4 KiB. A proxy with a 4 KiB buffer \
             for the headers of an answer refuses it, as nginx does with its default \
             proxy_buffer_size"
        );
    }
    walk::write(&checked, &cargo_dir("OUT_DIR")?)
}

fn cargo_dir(name: &str) -> Result<PathBuf, Refusal> {
    std::env::var_os(name)
        .map(|dir| Path::new(&dir).to_path_buf())
        .ok_or_else(|| Refusal::Read {
            path: name.to_owned(),
            error: "cargo did not set it".to_owned(),
        })
}
