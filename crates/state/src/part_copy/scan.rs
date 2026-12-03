//! The scan of the text of an object of another part for a name of a table of this part.

use sqlite_base::part::Part;

/// The words after which a text in single quotes is a name, as SQLite takes one where a name
/// stands: `FROM 'accounts'`, `INSERT INTO 'accounts'`, `ON 'accounts'`.
const BEFORE_A_NAME: [&str; 9] = [
    "from",
    "into",
    "update",
    "table",
    "join",
    "references",
    "on",
    "exists",
    "trigger",
];

/// The first name of a table of `part` that `sql` names: a word outside quotes, a name in double
/// quotes, in brackets or in backticks, or a text in single quotes where a name stands, after a
/// word of [`BEFORE_A_NAME`] or a dot. Comments are passed over. A guard of the rule that no object
/// of another part names a table of the part. No such object runs in the copy, which makes each
/// object from the reference alone, so the scan need not find every spelling that SQLite takes.
pub(super) fn named(sql: &str, part: Part) -> Option<String> {
    let mut text = sql.chars().peekable();
    let (mut word, mut last) = (String::new(), String::new());
    let found = |name: &str| part.holds(name).then(|| name.to_owned());
    while let Some(letter) = text.next() {
        if letter.is_alphanumeric() || letter == '_' || letter == '$' {
            word.push(letter.to_ascii_lowercase());
            continue;
        }
        if !word.is_empty() {
            if let Some(name) = found(&word) {
                return Some(name);
            }
            last = std::mem::take(&mut word);
        }
        match letter {
            '-' if text.peek() == Some(&'-') => {
                for skipped in text.by_ref() {
                    if skipped == '\n' {
                        break;
                    }
                }
            }
            '/' if text.peek() == Some(&'*') => {
                text.next();
                let mut previous = ' ';
                for skipped in text.by_ref() {
                    if previous == '*' && skipped == '/' {
                        break;
                    }
                    previous = skipped;
                }
            }
            '"' | '[' | '`' | '\'' => {
                let close = match letter {
                    '[' => ']',
                    other => other,
                };
                let mut quoted = String::new();
                while let Some(inside) = text.next() {
                    if inside == close {
                        // A doubled quote is one quote inside the text.
                        if close != ']' && text.peek() == Some(&close) {
                            text.next();
                            quoted.push(close);
                            continue;
                        }
                        break;
                    }
                    quoted.push(inside);
                }
                let a_name =
                    letter != '\'' || last == "." || BEFORE_A_NAME.contains(&last.as_str());
                if a_name && let Some(name) = found(&quoted) {
                    return Some(name);
                }
                last = String::from("\"");
            }
            '.' => last = String::from("."),
            letter if letter.is_whitespace() => {}
            _ => last.clear(),
        }
    }
    found(&word)
}
