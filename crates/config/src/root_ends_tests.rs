//! A root whose path ends in `/` or `/.` is judged as the same path without that end.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use super::*;

/// The three roots under `base`, as a test makes them with no flag read.
fn roots_in(base: &Path) -> Roots {
    let decided = |name: &str| Decided {
        path: base.join(name),
        source: Source::Flag,
    };
    Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    }
}

/// The same refusal where the path of a root ends in `/`, in `/.` or in several of them: a look
/// at such a path follows the link. For each flag, for `bootstrap.toml`, and for roots that no
/// flag gave. Nothing is written through the link, and the mode of what it names stays.
#[cfg(unix)]
#[test]
fn a_root_that_is_a_symbolic_link_is_refused_whatever_the_end_of_its_path() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    let plain = |name: &str| Some(dir.path().join(name));
    let given = || RootArgs {
        config_dir: plain("config"),
        state_dir: plain("state"),
        runtime_dir: plain("run"),
        ..RootArgs::default()
    };

    for end in ["", "/", "//", "/.", "/./", "/./."] {
        let path = PathBuf::from(format!("{}{end}", link.display()));
        let mut by_hand = roots_in(dir.path());
        by_hand.state.path.clone_from(&path);
        let bootstrap = Bootstrap {
            state_dir: Some(path.clone()),
            ..Bootstrap::default()
        };
        let [mut config, mut state, mut runtime, mut from_file] = [(); 4].map(|()| given());
        config.config_dir = Some(path.clone());
        state.state_dir = Some(path.clone());
        runtime.runtime_dir = Some(path);
        from_file.state_dir = None;
        for (case, roots) in [
            (
                "--config-dir",
                Roots::resolve(&config, &Bootstrap::default()),
            ),
            ("--state-dir", Roots::resolve(&state, &Bootstrap::default())),
            (
                "--runtime-dir",
                Roots::resolve(&runtime, &Bootstrap::default()),
            ),
            ("bootstrap.toml", Roots::resolve(&from_file, &bootstrap)),
            ("no flag", by_hand),
        ] {
            let error = make_roots(&roots)
                .err()
                .unwrap_or_else(|| panic!("{case} took link{end}"));
            assert!(
                error.to_string().contains("this root is a symbolic link"),
                "{case} link{end}: {error}"
            );
        }
    }
    let mode = std::fs::metadata(&elsewhere).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755, "the mode behind the link changed");
    assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
}

/// A directory that is no link is taken with each of those ends, and one that is missing is
/// made.
#[test]
fn a_root_whose_path_ends_in_a_slash_or_a_dot_is_used_and_made() {
    for end in ["/", "/.", "/./"] {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| {
            Some(PathBuf::from(format!(
                "{}/{name}{end}",
                dir.path().display()
            )))
        };
        std::fs::create_dir(dir.path().join("config")).unwrap();
        let args = RootArgs {
            config_dir: at("config"),
            state_dir: at("state"),
            runtime_dir: at("run"),
            ..RootArgs::default()
        };
        let roots = Roots::resolve(&args, &Bootstrap::default());
        prepare(&roots).unwrap_or_else(|error| panic!("{end}: {error}"));
        assert!(dir.path().join("state").is_dir(), "{end}");
    }
}
