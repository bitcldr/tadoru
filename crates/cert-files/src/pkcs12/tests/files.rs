//! The test file that no exporter writes: `bare-empty.p12`, the file `openssl3-empty.p12` with its
//! MAC over no bytes of password, the second form of the empty password. OpenSSL checks it
//! (`make.sh check-bare`). It is written where `TADORU_WRITE_PKCS12_FILES` is set, and else held to
//! what it must be.

use super::{BARE_EMPTY, Edit, OPENSSL3_EMPTY, opened};
use crate::pkcs12::{Form, Unopened};

#[test]
fn bare_empty() {
    let written = Edit::of(OPENSSL3_EMPTY).write(&[]);
    if std::env::var_os("TADORU_WRITE_PKCS12_FILES").is_some() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/pkcs12/bare-empty.p12"
        );
        std::fs::write(path, &written).unwrap();
        return;
    }
    // The checked-in file is that file of OpenSSL with a new MAC, and nothing else changed.
    assert_eq!(BARE_EMPTY, written.as_slice());
    let (result, calls) = opened(BARE_EMPTY, "");
    assert_eq!(
        (result.map(|opened| opened.form), calls),
        (Ok(Form::Bare), vec![2048, 2048])
    );
    // The control: the file of OpenSSL opens in the terminated form, which the bare file refuses.
    assert_eq!(
        opened(OPENSSL3_EMPTY, "").0.map(|opened| opened.form),
        Ok(Form::Terminated)
    );
    assert_ne!(
        opened(BARE_EMPTY, "").0.map(|opened| opened.form),
        Ok(Form::Terminated)
    );
    assert_eq!(opened(BARE_EMPTY, "x").0.unwrap_err(), Unopened::Refused);
}
