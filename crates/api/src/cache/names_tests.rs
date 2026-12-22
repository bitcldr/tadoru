use super::super::tests::{Answering, call, prompt, served};
use super::*;
use crate::cache::OnDisk;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tadoru_core::Role;

fn find_as(token: &str, query: &str) -> Request<Body> {
    Request::builder()
        .uri(format!("/api/cache/names{query}"))
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

/// A search answers each name with its types, the state of each, and the counts, and leaves out
/// `does_not_exist` as null where the cache holds no denial of the name.
#[tokio::test]
async fn a_search_answers_the_names_and_their_states() {
    let (_dir, router, token) = prompt(Role::Viewer);
    let (status, _, body) = call(&router, find_as(&token, "?text=found&state=failed")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        answered,
        serde_json::json!({
            "names": [{
                "name": "foundname.example.",
                "types": [
                    {"type": "A", "state": "live"},
                    {"type": "AAAA", "state": "failed"},
                ],
                "does_not_exist": "stale",
            }],
            "more": "foundname.example.",
            "total": 7,
            "failed": 3,
            "stale": 2,
            "names_hidden": false,
        })
    );
}

/// The task gets the text, the state, the page and the name before it, as the caller sent them.
#[test]
fn a_search_is_read_from_its_parameters() {
    let read = |text: &str, state: &str, limit: &str, after: &str| {
        search_of(FindNames {
            text: Some(text.to_string()),
            state: Some(state.to_string()),
            limit: Some(limit.to_string()),
            after: Some(after.to_string()),
        })
    };
    let search = read("News", "stale", "20", "a.example.").unwrap();
    assert_eq!(search.text, SearchText::new("news").unwrap());
    assert_eq!(search.state, Some(Trouble::Stale));
    assert_eq!(search.limit(), 20);
    assert_eq!(search.after(), Name::from_text("a.example").as_ref());
    let bare = search_of(FindNames::default()).unwrap();
    assert_eq!((bare.state, bare.limit()), (None, Page::DEFAULT));
    assert!(bare.after().is_none());
}

/// Each parameter that a search cannot use is a 400 that names it.
#[tokio::test]
async fn a_search_this_route_cannot_read_is_refused() {
    let (_dir, router, token) = prompt(Role::Viewer);
    let long = format!("?text={}", "a".repeat(SearchText::LONGEST + 1));
    for (query, named) in [
        ("?limit=0", "limit"),
        ("?limit=1001", "limit"),
        ("?limit=many", "limit"),
        ("?state=live", "state"),
        ("?state=", "state"),
        ("?after=a..b", "after"),
        ("?text=two%20words", "text"),
        ("?text=b%C3%BCcher", "text"),
        (long.as_str(), "text"),
    ] {
        let (status, _, body) = call(&router, find_as(&token, query)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert!(body.contains(named), "{query}: {body}");
    }
}

/// With `store_names` off in what is running, nothing of a search leaves, not even a count,
/// whatever the task answered.
#[tokio::test]
async fn a_search_says_nothing_with_names_off() {
    let (_dir, router, token) = prompt(Role::Admin);
    let patch = Request::builder()
        .method("PATCH")
        .uri("/api/server")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"store_names": false}"#))
        .unwrap();
    let (status, _, body) = call(&router, patch).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = call(&router, find_as(&token, "?text=found")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        r#"{"names":[],"more":null,"total":0,"failed":0,"stale":0,"names_hidden":true}"#
    );
}

/// A search and a browse share one slot, because both walk the whole cache: while one runs, the
/// other is a 429 with `Retry-After: 1`.
#[tokio::test]
async fn a_search_and_a_browse_share_one_slot() {
    let (_dir, router, token) = served(
        Role::Viewer,
        Answering::NoSearch(OnDisk::Removed),
        std::time::Duration::from_millis(100),
    );
    let (status, _, body) = call(&router, find_as(&token, "?text=a")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    for path in ["/api/cache", "/api/cache/names"] {
        let request = Request::builder()
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{path}: {body}");
        assert_eq!(headers.get(axum::http::header::RETRY_AFTER).unwrap(), "1");
    }
}

/// The word of the kernel on the socket is no credential here, because no command searches.
#[tokio::test]
async fn the_socket_is_no_credential_for_a_search() {
    let (_dir, router, _token) = prompt(Role::Viewer);
    let mut request = Request::builder()
        .uri("/api/cache/names")
        .body(Body::empty())
        .unwrap();
    request.extensions_mut().insert(crate::Local {
        uid: 998,
        pid: None,
    });
    let (status, _, body) = call(&router, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}
