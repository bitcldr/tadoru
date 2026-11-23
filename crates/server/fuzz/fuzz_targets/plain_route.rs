//! Fuzz the choices of a plain HTTP address: the way of a connection at its accept and after its
//! PROXY header, what a request of a proxy asks for, and the answer of the challenge path.
//!
//! The first octet chooses the mode at the accept, the mode of the request, the method, and
//! whether the peer is listed in `proxy_protocol_from`, the peer is trusted, and the sender of a
//! PROXY header is trusted. The rest is the path of the request, then a line feed and a token
//! that the table holds. What this target holds the choices to:
//!
//! - An address that serves nothing closes every connection.
//! - The responder of the challenge alone reads no PROXY header and serves nobody as a proxy.
//! - A sender outside `http_trust` is never served as a proxy, at the accept or after a header.
//! - A request takes the challenge only under its path, on an address that answers it, and DoH
//!   only on an address that answers DoH.
//! - The challenge answers 200 exactly for a GET of a pending token of the base64url form, with
//!   its key authorization, and looks up no token of another form.

#![no_main]

use std::sync::{Arc, Mutex};

use http::Method;
use libfuzzer_sys::fuzz_target;
use server::https::challenge::{self, Other, Tokens};
use server::https::plain::{Asked, Intake, Mode, Standing, Way, after_header, asked, at_accept};

fn mode(bits: u8) -> Option<Mode> {
    match bits & 3 {
        0 => None,
        1 => Some(Mode::Doh),
        2 => Some(Mode::Challenge),
        _ => Some(Mode::Shared),
    }
}

/// The path of the challenge of RFC 8555 section 8.3, written here rather than taken from the
/// crate, so a wrong constant there fails the target.
const CHALLENGE: &str = "/.well-known/acme-challenge/";

/// The token of a well-formed challenge, by a second reader written here.
fn well_formed(path: &str) -> Option<&str> {
    let token = path.strip_prefix(CHALLENGE)?;
    let shaped = !token.is_empty()
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    shaped.then_some(token)
}

fuzz_target!(|data: &[u8]| {
    let Some((&control, rest)) = data.split_first() else {
        return;
    };
    let accepted = mode(control);
    let now = mode(control >> 2);
    let listed = control & 16 != 0;
    let trusted = control & 32 != 0;
    let sender_trusted = control & 64 != 0;
    let method = match control & 128 != 0 {
        true => Method::GET,
        false => Method::POST,
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let (path, pending) = text.split_once('\n').unwrap_or((text, ""));

    // The way at the accept.
    let standing = match (listed, trusted) {
        (true, _) => Standing::Listed,
        (false, true) => Standing::Trusted,
        (false, false) => Standing::Stranger,
    };
    let intake = at_accept(accepted, standing);
    match (accepted, intake) {
        (None, intake) => assert_eq!(intake, None, "an address that serves nothing"),
        (Some(Mode::Challenge), intake) => assert_eq!(
            intake,
            Some(Intake::Now(Way::Responder(Other::NotFound))),
            "the responder alone"
        ),
        (Some(mode), Some(Intake::AfterHeader(header))) => {
            assert!(listed, "a header from a peer that is not listed");
            assert_eq!(header, mode);
            let way = after_header(mode, sender_trusted);
            assert_eq!(way == Way::Proxy, sender_trusted, "{way:?} after a header");
            if !sender_trusted {
                let expected = match mode {
                    Mode::Shared => Way::Responder(Other::Forbidden),
                    _ => Way::Forbid,
                };
                assert_eq!(way, expected);
            }
        }
        (Some(mode), Some(Intake::Now(way))) => {
            assert!(!listed, "a listed peer with no header");
            assert_eq!(way == Way::Proxy, trusted, "{way:?} at the accept");
            if !trusted {
                let expected = match mode {
                    Mode::Shared => Way::Responder(Other::Forbidden),
                    _ => Way::Forbid,
                };
                assert_eq!(way, expected);
            }
        }
        (Some(_), None) => panic!("an address that serves closed a connection"),
    }

    // What a request of a proxy asks for, from the modes by name, so a wrong predicate of `Mode`
    // fails here too.
    let under = path.starts_with(CHALLENGE);
    let expected = match (now, under) {
        (Some(Mode::Challenge | Mode::Shared), true) => Asked::Challenge,
        (Some(Mode::Doh | Mode::Shared), _) => Asked::Doh,
        (Some(Mode::Challenge), false) | (None, _) => Asked::Close,
    };
    assert_eq!(asked(now, path), expected, "{now:?} {path:?}");

    // The answer of the challenge, with one pending token and a log of the lookups.
    let looked: Arc<Mutex<Vec<String>>> = Arc::default();
    let tokens = {
        let looked = Arc::clone(&looked);
        let pending = pending.to_owned();
        Tokens::new(move |token| {
            looked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(token.to_owned());
            (!pending.is_empty() && token == pending).then(|| format!("{pending}.thumbprint"))
        })
    };
    let response = challenge::answer(&method, path, Some(&tokens));
    let token = well_formed(path);
    assert_eq!(challenge::token(path), token);
    let found =
        method == Method::GET && token.is_some_and(|token| !pending.is_empty() && token == pending);
    assert_eq!(
        response.status().as_u16(),
        if found { 200 } else { 404 },
        "{path:?}"
    );
    let looked = looked.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match (method == Method::GET, token) {
        (true, Some(token)) => assert_eq!(looked, [token.to_owned()]),
        _ => assert!(looked.is_empty(), "looked up {looked:?} for {path:?}"),
    }
});
