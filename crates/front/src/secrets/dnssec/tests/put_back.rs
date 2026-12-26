//! The way back of a retired key file to `keys.toml`.

use super::*;

/// Each call syncs, also where an earlier one did the rename. Break: end with no sync there.
#[test]
fn a_return_has_its_steps() {
    let (case, identity) = Case::with(1);
    let name = case.retired_name(identity).unwrap();
    assert_eq!(case.retire(identity, &name), KeyRetirement::Done);
    let absent = &[Step::LookKeys][..];
    for after in [
        [absent, &FILE, &[Step::ReturnKeys], &SYNCED].concat(),
        [&FILE[..], &SYNCED].concat(),
    ] {
        case.clear();
        assert_eq!(case.files.put_back(&case.zone, identity, &name), Ok(()));
        assert_eq!(case.seen(), [case.walk(), after].concat());
        assert_eq!(case.current(), Some(identity));
        assert_eq!(case.names(), BTreeSet::from([KEYS.to_owned()]));
    }
}

/// A return that fails at any step keeps the file at one of the two names, and the same call after a
/// restart ends it. Break: a failed sync as `Ok`.
#[test]
fn a_return_that_fails_is_done_again() {
    let name = retired(1, 1);
    let start = || {
        let (case, identity) = Case::with(1);
        assert_eq!(case.retire(identity, &name), KeyRetirement::Done);
        (case, identity)
    };
    let done = |case: &Case, identity| {
        assert_eq!(case.files.put_back(&case.zone, identity, &name), Ok(()));
        assert!(case.at(KEYS).exists());
    };
    let (case, identity) = start();
    for cut in case.cuts(|case| done(case, identity)) {
        let (mut case, identity) = start();
        case.cut(cut);
        let back = case.files.put_back(&case.zone, identity, &name);
        // The look after the rename sees that it took.
        let took = (cut.step, cut.when) == (Step::ReturnKeys, When::After);
        assert_eq!(back.is_ok(), took, "{cut:?}: {back:?}");
        assert_eq!(case.names().len(), 1, "{cut:?}");
        case.restart();
        done(&case, identity);
    }
}

/// A return never goes over a file, also over one that comes right before the rename and where the
/// file system has no rename that keeps a taken name. Breaks: a rename that replaces; a file at the
/// retired name that is not compared.
#[test]
fn a_return_replaces_nothing() {
    let codes = NO_RENAME.map(|code| Some(code.raw_os_error()));
    for code in codes.into_iter().chain([None]) {
        let (case, identity) = Case::with(1);
        let name = case.retired_name(identity).unwrap();
        assert_eq!(case.retire(identity, &name), KeyRetirement::Done);
        let back = || case.files.put_back(&case.zone, identity, &name);
        let faults = &case.files.files.faults;
        if let Some(code) = code {
            faults.fail_with(Step::ReturnKeys, When::Before, code);
        }
        let path = case.at(KEYS);
        let late = move || std::fs::write(path, "x").unwrap();
        faults.before_step(Step::ReturnKeys, late);
        assert_eq!(back(), Err(KeyFileFault::Other), "{code:?}");
        assert_eq!(std::fs::read(case.at(KEYS)).unwrap(), b"x");
        assert!(case.at(name.as_str()).exists());
        std::fs::remove_file(case.at(KEYS)).unwrap();
        assert_eq!(back(), Ok(()), "{code:?}");
        assert_eq!(case.current(), Some(identity));

        case.clear();
        let other = keys(1).identity();
        let refused = case.files.put_back(&case.zone, other, &name);
        assert_eq!(refused, Err(KeyFileFault::Other));
    }
    let (case, identity) = Case::with(1);
    let name = case.retired_name(identity).unwrap();
    assert_eq!(case.retire(identity, &name), KeyRetirement::Done);
    let other = keys(1).identity();
    let refused = case.files.put_back(&case.zone, other, &name);
    assert_eq!(refused, Err(KeyFileFault::Other));
    assert_eq!(case.files.retired_as(&case.zone, &name), Ok(Some(identity)));
    assert_eq!(case.current(), None);
}

/// The old key file is durable at its retired name before the new one moves, so no power cut can
/// leave the new one alone. Break: a retirement that is done with no sync.
#[test]
fn a_retired_file_is_durable_before_the_new_one_moves() {
    let (case, from) = Case::with(1);
    let name = case.retired_name(from).unwrap();
    let to = case.prepare(Some(from), 2).unwrap();
    case.clear();
    assert_eq!(case.retire(from, &name), KeyRetirement::Done);
    assert_eq!(case.commit(None, to), KeyCommit::Written);
    let seen = case.seen();
    let at = |step| seen.iter().position(|seen| *seen == step).unwrap();
    assert_eq!(seen[at(Step::RetireKeys)..][1..3], SYNCED);
    assert!(at(Step::RetireKeys) + 2 < at(Step::CommitKeys));
    assert_eq!(case.files.retired_as(&case.zone, &name), Ok(Some(from)));
    assert_eq!(case.current(), Some(to));
}

/// A file that nobody can read has its retired name all the same, and its mode is its fault: a look
/// that fails as a disk does would never end. The same for `keys.toml`. Break: the open comes before
/// the look at the mode, for a user that is not root.
#[test]
fn a_file_that_nobody_can_read_has_a_sure_answer() {
    let (case, from) = Case::with(1);
    let name = case.retired_name(from).unwrap();
    let is_taken = || case.files.is_retired_name_taken(&case.zone, &name);
    let refused = Err(KeyFileFault::Refused(SecretFault::WrongMode));
    assert_eq!(is_taken(), Ok(false));
    case.place(name.as_str(), b"x");
    set_mode(&case.at(name.as_str()), 0);
    case.clear();
    assert_eq!(is_taken(), Ok(true));
    assert_eq!(case.seen(), [case.walk(), vec![Step::LookKeys]].concat());
    let taken = KeyRetirement::NotRetired(KeyFileFault::NameTaken);
    assert_eq!(case.retire(from, &name), taken);

    std::fs::remove_file(case.at(KEYS)).unwrap();
    assert_eq!(case.files.retired_as(&case.zone, &name), refused);
    let missing = ZoneId::new("other").unwrap();
    let is_taken = case.files.is_retired_name_taken(&missing, &name);
    assert_eq!(is_taken, Ok(false));

    let (case, _) = Case::with(1);
    set_mode(&case.at(KEYS), 0);
    assert_eq!(case.files.current(&case.zone), refused);
}

/// The keys of a retired file come with the apex that it names. A file that is cut or refused gives
/// its fault. Break: an empty file with a wrong mode counts as damaged, as a prepared one does.
#[test]
fn a_retired_file_gives_its_keys() {
    let (case, from) = Case::with(1);
    let name = case.retired_name(from).unwrap();
    let read = || case.files.read_retired(&case.zone, &name);
    assert!(matches!(read(), Ok(None)));
    assert_eq!(case.retire(from, &name), KeyRetirement::Done);
    let file = read().unwrap().unwrap();
    assert_eq!((file.identity(), file.apex()), (from, &apex()));
    case.place(name.as_str(), b"");
    assert_eq!(read().map(drop), Err(KeyFileError::NotTheForm.into()));
    set_mode(&case.at(name.as_str()), 0);
    let refused = KeyFileFault::Refused(SecretFault::WrongMode);
    assert_eq!(read().map(drop), Err(refused));
}
