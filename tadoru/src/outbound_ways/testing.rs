//! The fixture that tests of the binary outside the outbound ways take too: the routes of a proxy.

use super::Routes;

/// Routes through a proxy of `kind` at a loopback address for every kind of request, with a user
/// where `user` holds, as a revision in force writes them into the handles of the run.
#[allow(clippy::expect_used)]
pub(crate) fn proxy_routes(kind: tadoru_core::ProxyKind, user: bool) -> Routes {
    let proxy = tadoru_core::Proxy::new(kind, ([127, 0, 0, 1], 9050).into());
    let kinds = tadoru_core::RequestKind::WORDS
        .iter()
        .filter_map(|word| tadoru_core::RequestKind::parse(word))
        .collect();
    tadoru_core::Routes::new(proxy, kinds, Vec::new(), user.then(|| String::from("dns")))
        .expect("routes")
}
