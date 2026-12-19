//! A small reader of the tokens of Rust source, for the guards of the surface: the code with its
//! comments and the text of its strings blanked, the words and the marks of a path with their lines,
//! and the names that a `use` binds. It reads text, so a macro that builds a name passes it.

/// A word of the code, an identifier, or one mark: `:` `{` `}` `,` `*` `=` `;` `<` `>` `(` `)` `#`
/// `[` `]`, or `~` for any other character, which no path crosses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Token {
    Word(String),
    Mark(char),
}

/// A token and the line that holds it, from 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct At {
    pub token: Token,
    pub line: usize,
}

impl At {
    /// Whether this token is the word `word`.
    pub fn is(&self, word: &str) -> bool {
        matches!(&self.token, Token::Word(found) if found == word)
    }

    /// Whether this token is the mark `mark`.
    pub fn is_mark(&self, mark: char) -> bool {
        self.token == Token::Mark(mark)
    }

    /// The word of this token, if it is one.
    pub fn word(&self) -> Option<&str> {
        match &self.token {
            Token::Word(word) => Some(word),
            Token::Mark(_) => None,
        }
    }
}

/// `source` with each comment and the text of each string and character literal blanked to spaces.
/// Each line keeps its place.
pub fn code(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let blank = |c: char| if c == '\n' { '\n' } else { ' ' };
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        let next = chars.get(at + 1).copied();
        let ident_before = at > 0 && (chars[at - 1].is_alphanumeric() || chars[at - 1] == '_');
        if c == '/' && next == Some('/') {
            while at < chars.len() && chars[at] != '\n' {
                out.push(' ');
                at += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while at < chars.len() {
                if chars[at] == '/' && chars.get(at + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    at += 2;
                } else if chars[at] == '*' && chars.get(at + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    at += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(blank(chars[at]));
                    at += 1;
                }
            }
        } else if c == 'r' && matches!(next, Some('"' | '#')) && raw_string_at(&chars, at) {
            let mut hashes = 0;
            let mut end = at + 1;
            while chars.get(end) == Some(&'#') {
                hashes += 1;
                end += 1;
            }
            let closing: Vec<char> = std::iter::once('"')
                .chain(std::iter::repeat_n('#', hashes))
                .collect();
            end += 1;
            while end < chars.len() && chars[end..].get(..closing.len()) != Some(&closing[..]) {
                end += 1;
            }
            let end = (end + closing.len()).min(chars.len());
            out.extend(chars[at..end].iter().map(|c| blank(*c)));
            at = end;
        } else if c == '"' {
            out.push(' ');
            at += 1;
            while at < chars.len() && chars[at] != '"' {
                if chars[at] == '\\' && at + 1 < chars.len() {
                    out.push(' ');
                    at += 1;
                }
                out.push(blank(chars[at]));
                at += 1;
            }
            out.push(' ');
            at += 1;
        } else if c == '\'' && !ident_before && char_literal_at(&chars, at) {
            let mut end = at + 1;
            while end < chars.len() && chars[end] != '\'' {
                end += if chars[end] == '\\' { 2 } else { 1 };
            }
            let end = (end + 1).min(chars.len());
            out.extend(chars[at..end].iter().map(|c| blank(*c)));
            at = end;
        } else {
            out.push(c);
            at += 1;
        }
    }
    out
}

/// Whether the `r` at `at` opens a raw string: no identifier before it, or a lone `b` or `c`, and
/// a quote after its hashes.
fn raw_string_at(chars: &[char], at: usize) -> bool {
    let ident = |at: usize| chars[at].is_alphanumeric() || chars[at] == '_';
    let free = at == 0
        || !ident(at - 1)
        || (matches!(chars[at - 1], 'b' | 'c') && (at == 1 || !ident(at - 2)));
    let mut end = at + 1;
    while chars.get(end) == Some(&'#') {
        end += 1;
    }
    free && chars.get(end) == Some(&'"')
}

/// Whether the quote at `at` opens a character literal, not a lifetime: `'x'` or `'\..'`.
fn char_literal_at(chars: &[char], at: usize) -> bool {
    matches!(
        (chars.get(at + 1), chars.get(at + 2)),
        (Some('\\'), _) | (Some(_), Some('\''))
    )
}

/// The tokens of `source`, after [`code`], each with its line. A raw identifier, `r#name`, reads
/// as `name`, and a lifetime is one `~`.
pub fn tokens(source: &str) -> Vec<At> {
    let code = code(source);
    let chars: Vec<char> = code.chars().collect();
    let mut found = Vec::new();
    let mut word = String::new();
    let mut line = 1;
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        at += 1;
        if c.is_alphanumeric() || c == '_' {
            if word.is_empty() && c == 'r' && chars.get(at) == Some(&'#') {
                at += 1;
            } else {
                word.push(c);
            }
            continue;
        }
        if !word.is_empty() {
            found.push(At {
                token: Token::Word(std::mem::take(&mut word)),
                line,
            });
        }
        if c == '\'' {
            while chars
                .get(at)
                .is_some_and(|next| next.is_alphanumeric() || *next == '_')
            {
                at += 1;
            }
            found.push(At {
                token: Token::Mark('~'),
                line,
            });
            continue;
        }
        match c {
            '\n' => line += 1,
            ':' | '{' | '}' | ',' | '*' | '=' | ';' | '<' | '>' | '(' | ')' | '#' | '[' | ']' => {
                found.push(At {
                    token: Token::Mark(c),
                    line,
                });
            }
            c if c.is_whitespace() => {}
            _ => found.push(At {
                token: Token::Mark('~'),
                line,
            }),
        }
    }
    if !word.is_empty() {
        found.push(At {
            token: Token::Word(word),
            line,
        });
    }
    found
}

/// What one `use` item binds: the path, from its first word, and the local name, which is the last
/// word, the word after `as`, or none for a glob (`*`) or `_`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub path: Vec<String>,
    pub local: Option<String>,
}

/// The bindings of the `use` at `at`: through braces, `self`, `as` and globs. A leading `::` is
/// left out. Also gives the index of the token past its `;`.
pub fn use_bindings(tokens: &[At], at: usize) -> (Vec<Binding>, usize) {
    fn walk(tokens: &[At], mut at: usize, prefix: &[String], found: &mut Vec<Binding>) -> usize {
        match tokens.get(at) {
            Some(token) if token.is_mark('*') => {
                let mut path = prefix.to_vec();
                path.push("*".to_owned());
                found.push(Binding { path, local: None });
                at + 1
            }
            Some(token) if token.is_mark('{') => {
                at += 1;
                while at < tokens.len() && !tokens[at].is_mark('}') {
                    at = walk(tokens, at, prefix, found).max(at + 1);
                    if tokens.get(at).is_some_and(|token| token.is_mark(',')) {
                        at += 1;
                    }
                }
                at + 1
            }
            Some(token) if token.word().is_some() => {
                let word = token.word().unwrap_or_default().to_owned();
                let mut path = prefix.to_vec();
                if word != "self" {
                    path.push(word);
                }
                at += 1;
                if tokens.get(at).is_some_and(|token| token.is_mark(':'))
                    && tokens.get(at + 1).is_some_and(|token| token.is_mark(':'))
                {
                    return walk(tokens, at + 2, &path, found);
                }
                let mut local = path.last().cloned();
                if tokens.get(at).is_some_and(|token| token.is("as")) {
                    local = tokens
                        .get(at + 1)
                        .and_then(At::word)
                        .filter(|alias| *alias != "_")
                        .map(str::to_owned);
                    at += 2;
                }
                found.push(Binding { path, local });
                at
            }
            _ => at + 1,
        }
    }
    let mut found = Vec::new();
    let mut start = at + 1;
    while tokens.get(start).is_some_and(|token| token.is_mark(':')) {
        start += 1;
    }
    let end = walk(tokens, start, &[], &mut found);
    let mut past = end;
    while past < tokens.len() && !tokens[past].is_mark(';') {
        past += 1;
    }
    (found, past + 1)
}

/// Each path of words joined by `::` in `tokens`, from its first word, with the index of that
/// word. A path that a `::` starts leaves the `::` out.
pub fn paths(tokens: &[At]) -> Vec<(usize, Vec<String>)> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < tokens.len() {
        let Some(first) = tokens[at].word() else {
            at += 1;
            continue;
        };
        let start = at;
        let mut path = vec![first.to_owned()];
        at += 1;
        while tokens.get(at).is_some_and(|token| token.is_mark(':'))
            && tokens.get(at + 1).is_some_and(|token| token.is_mark(':'))
        {
            match tokens.get(at + 2).and_then(At::word) {
                Some(next) => {
                    path.push(next.to_owned());
                    at += 3;
                }
                None => break,
            }
        }
        found.push((start, path));
    }
    found
}

/// Whether the `use` at `at` is visible past its module: `pub`, `pub(crate)`, `pub(super)`,
/// `pub(self)` or `pub(in ..)` right before it. Only a plain `use` is private.
pub fn visible_use(tokens: &[At], at: usize) -> bool {
    let Some(before) = at.checked_sub(1).and_then(|before| tokens.get(before)) else {
        return false;
    };
    if before.is("pub") {
        return true;
    }
    if !before.is_mark(')') {
        return false;
    }
    let mut depth = 0usize;
    let mut look = at - 1;
    loop {
        if tokens[look].is_mark(')') {
            depth += 1;
        } else if tokens[look].is_mark('(') {
            depth -= 1;
            if depth == 0 {
                return look > 0 && tokens[look - 1].is("pub");
            }
        }
        if look == 0 {
            return false;
        }
        look -= 1;
    }
}

/// The index past the item that starts at `at`, as a guard leaves out an item under a `cfg`: to its
/// `;` or the end of its braces. The depth counts over `()`, `[]` and `{}` from the start of the
/// item. A field or a parameter has neither end: it ends at a comma of depth 0, or at a closing
/// delimiter below the depth of its start, which closes what holds it and stays.
pub fn item_end(all: &[At], mut at: usize) -> usize {
    let mut depth = 0usize;
    while let Some(token) = all.get(at) {
        if token.is_mark('(') || token.is_mark('[') || token.is_mark('{') {
            depth += 1;
        } else if token.is_mark(')') || token.is_mark(']') || token.is_mark('}') {
            let Some(inside) = depth.checked_sub(1) else {
                return at;
            };
            depth = inside;
            if depth == 0 && token.is_mark('}') {
                return at + 1;
            }
        } else if depth == 0 && (token.is_mark(';') || token.is_mark(',')) {
            return at + 1;
        }
        at += 1;
    }
    at
}
