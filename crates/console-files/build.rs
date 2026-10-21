//! With the feature `embed`, checks the unpacked console against `console.toml` and writes
//! `files.rs` into `OUT_DIR` (`docs/10-web-console/01-console-listener.md`). Without it, it does
//! nothing. It runs `src/check.rs` and `src/walk.rs`, the files that the tests of the crate test.

#[allow(dead_code)]
#[path = "src/check.rs"]
mod check;
#[allow(dead_code)]
#[path = "src/walk.rs"]
mod walk;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use check::{Pin, Refusal};

fn main() -> ExitCode {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=TADORU_CONSOLE_DIR");
    if std::env::var_os("CARGO_FEATURE_EMBED").is_none() {
        return ExitCode::SUCCESS;
    }
    match embed() {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => {
            eprintln!("{refusal}");
            ExitCode::FAILURE
        }
    }
}

fn embed() -> Result<(), Refusal> {
    let manifest = cargo_dir("CARGO_MANIFEST_DIR")?;
    let pin_path = manifest.join("console.toml");
    let root = walk::console_dir(&manifest, std::env::var_os("TADORU_CONSOLE_DIR"));
    println!("cargo:rerun-if-changed={}", pin_path.display());
    println!("cargo:rerun-if-changed={}", root.display());

    let pin = Pin::read(&walk::read_pin(&pin_path)?)?;
    let files = walk::read(walk::list(&root)?)?;
    let files: Vec<(&[u8], &[u8])> = files
        .iter()
        .map(|(path, body)| (path.as_slice(), body.as_slice()))
        .collect();
    let checked = check::check(&pin, &files)?;

    let bytes = checked.policy.as_str().len();
    match checked.policy.warns() {
        false => println!("cargo:warning=the content security policy is {bytes} bytes"),
        true => println!(
            "cargo:warning=the content security policy is {bytes} bytes, past 4 KiB. A proxy with \
             a 4 KiB buffer for the headers of an answer refuses it, as nginx does with its \
             default proxy_buffer_size"
        ),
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
