//! The table of the HTTP-01 challenges that are pending (RFC 8555 section 8.3).
//!
//! The order task writes a token into [`Http01Tokens`] before it asks the authority to check, and
//! takes it away when the order ends. The plain HTTP listener of `server` answers the check on an
//! address of `acme_http_listen`, with a lookup over this table that the binary hands it. That
//! listener holds the path, the form of a token and the bounds of a connection
//! (`11-console-parity/07-web-service.md`, "One port for plain DoH and HTTP-01").

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;

/// The tokens of the challenges that are pending, each with its key authorization.
///
/// Cheap to clone: the clones share one table. The order task writes it, and every connection of
/// the responder reads it.
#[derive(Debug, Clone, Default)]
pub struct Http01Tokens {
    table: Arc<ArcSwap<HashMap<String, String>>>,
}

impl Http01Tokens {
    /// Answer `token` with `key_authorization` from now on.
    pub fn insert(&self, token: &str, key_authorization: &str) {
        self.table.rcu(|table| {
            let mut table = HashMap::clone(table);
            table.insert(token.to_owned(), key_authorization.to_owned());
            table
        });
    }

    /// Answer `token` with 404 from now on.
    pub fn remove(&self, token: &str) {
        self.table.rcu(|table| {
            let mut table = HashMap::clone(table);
            table.remove(token);
            table
        });
    }

    /// The key authorization of `token`, where it is pending.
    pub fn get(&self, token: &str) -> Option<String> {
        self.table.load().get(token).cloned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A token answers from its insert to its remove, in every clone, and the token of another
    /// order keeps its answer.
    #[test]
    fn a_token_answers_from_its_insert_to_its_remove() {
        let tokens = Http01Tokens::default();
        let reader = tokens.clone();
        assert_eq!(reader.get("tok_1"), None);
        tokens.insert("tok_1", "tok_1.thumbprint");
        tokens.insert("tok_2", "tok_2.thumbprint");
        assert_eq!(reader.get("tok_1").as_deref(), Some("tok_1.thumbprint"));
        tokens.remove("tok_1");
        assert_eq!(reader.get("tok_1"), None);
        assert_eq!(reader.get("tok_2").as_deref(), Some("tok_2.thumbprint"));
    }
}
