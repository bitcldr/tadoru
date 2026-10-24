//! The check of `TADORU_COMMIT`, the commit that a build names for itself
//! (`docs/10-web-console/02-session-and-node.md`). `build.rs` takes this file with `#[path]`, and
//! the binary compiles it only for its tests, so the tests test the code that the build runs.

/// The commit of the build, from the text of `TADORU_COMMIT`.
///
/// `None` where the variable is not set, or set to nothing: an image build that gets no build
/// argument leaves it empty. Otherwise 7 to 40 lower-case hexadecimal digits, and any other text is
/// refused with the reason, so a typo stops the build rather than reaching an answer.
pub fn check(text: Option<&str>) -> Result<Option<&str>, String> {
    let Some(text) = text.filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    let hex = text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !hex || !(7..=40).contains(&text.len()) {
        return Err(format!(
            "TADORU_COMMIT is {text:?}, and it takes 7 to 40 lower-case hexadecimal digits"
        ));
    }
    Ok(Some(text))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::check;

    /// A short hash and a whole one pass. Upper case, 6 digits, 41 digits, a newline and a letter
    /// past `f` are refused.
    #[test]
    fn the_check_takes_a_hash_and_refuses_anything_else() {
        let whole = "c1847881c1847881c1847881c1847881c1847881";
        assert_eq!(check(Some("c1847881")).unwrap(), Some("c1847881"));
        assert_eq!(check(Some("0123456")).unwrap(), Some("0123456"));
        assert_eq!(check(Some(whole)).unwrap(), Some(whole));
        for refused in [
            "C1847881",
            "c18478",
            "c1847881c1847881c1847881c1847881c18478810",
            "c1847881\n",
            "g1847881",
            " c1847881",
        ] {
            let why = check(Some(refused)).unwrap_err();
            assert!(why.contains("TADORU_COMMIT"), "{refused:?}: {why}");
        }
    }

    /// No variable and an empty one both give a build with no commit.
    #[test]
    fn no_text_is_no_commit() {
        assert_eq!(check(None).unwrap(), None);
        assert_eq!(check(Some("")).unwrap(), None);
    }
}
