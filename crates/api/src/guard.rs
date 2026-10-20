//! The doors into the API, and what each route needs at every door
//! (`10-web-console/01-console-listener.md`).
//!
//! A door is one way into the API: the socket `api.sock`, an address of `api_listen`, or an
//! address of `console_listen`. The door is a fact of the router, so no request reaches a handler
//! without the door that it came through. `ROUTES` holds each operation with what it needs, and
//! the guards of the later tasks of that file read it.

use axum::http::Method;

use crate::problem::Problem;

/// Which way a request came into the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// `api.sock`, where the kernel says who connected.
    Socket,
    /// An address of `api_listen`.
    Api,
    /// An address of `console_listen`.
    Console,
}

/// The door of this request, read from the extension that the outermost layer of
/// [`crate::router`] inserts.
///
/// It fails closed. A request with no door, from a router that somebody built without the layer,
/// answers 500. It never reads as the socket, because the socket is the door with the most trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FromDoor(pub Door);

impl<S> axum::extract::FromRequestParts<S> for FromDoor
where
    S: Send + Sync,
{
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Door>()
            .copied()
            .map(Self)
            .ok_or_else(no_door)
    }
}

/// The answer to a request that came through no door.
fn no_door() -> Problem {
    Problem::new(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "no-door",
        "The request came through no door",
        "the router of this request was built without its door, so the server cannot tell what \
         to trust",
    )
}

/// What a route needs from the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// No credential.
    Open,
    /// A credential whose account has at least the role `viewer`.
    Viewer,
    /// A credential whose account has at least the role `operator`.
    Operator,
    /// A credential whose account has the role `admin`.
    Admin,
    /// A credential of any role, for its own credentials. The handler checks whose they are.
    Own,
}

/// One operation of the API: a method on a path template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The method. `GET` stands for `HEAD` as well, because axum answers `HEAD` wherever it
    /// answers `GET`, and the OpenAPI document names `GET` alone.
    pub method: Method,
    /// The path template, as the OpenAPI document writes it, such as `/api/zones/{id}`.
    pub path: &'static str,
    /// What the caller needs.
    pub needs: Needs,
    /// Whether the kernel's word on the socket counts for this route: ADR-025, ADR-031, ADR-032,
    /// ADR-041 and ADR-087, with ADR-093 to come. Over TCP only the role counts. A row changes with
    /// the check of its handler, in the same commit.
    pub socket: bool,
    /// The most body, in bytes, that the route reads. Zero for a route that reads none.
    pub body: usize,
}

/// The most body of a change of the configuration: a file of text, or an object of settings.
const SETTINGS_BODY: usize = 1024 * 1024;

/// The most body of a small change, such as a login or a refresh.
const SMALL_BODY: usize = 16 * 1024;

/// The most body of a zone, which can hold many records.
const ZONE_BODY: usize = crate::MAX_BODY;

const fn read(path: &'static str, needs: Needs, socket: bool) -> Route {
    Route {
        method: Method::GET,
        path,
        needs,
        socket,
        body: 0,
    }
}

const fn change(
    method: Method,
    path: &'static str,
    needs: Needs,
    socket: bool,
    body: usize,
) -> Route {
    Route {
        method,
        path,
        needs,
        socket,
        body,
    }
}

/// Every operation of the API, with what it needs. A test holds it to the operations of the
/// OpenAPI document in both directions, so a method added to the router without a row fails.
pub const ROUTES: &[Route] = &[
    // The open routes.
    read("/api/health", Needs::Open, false),
    read("/api/openapi.json", Needs::Open, false),
    change(Method::POST, "/api/setup", Needs::Open, false, SMALL_BODY),
    change(Method::POST, "/api/session", Needs::Open, false, SMALL_BODY),
    // The reads.
    read("/api/server", Needs::Viewer, true),
    read("/api/node", Needs::Viewer, true),
    read("/api/revisions", Needs::Viewer, true),
    read("/api/blocking/sources", Needs::Viewer, true),
    read("/api/blocking/state", Needs::Viewer, true),
    read("/api/cache", Needs::Viewer, true),
    read("/api/zones", Needs::Viewer, true),
    read("/api/zones/{id}", Needs::Viewer, true),
    read("/api/zones/{id}/records", Needs::Viewer, true),
    read("/api/zones/{id}/export", Needs::Viewer, true),
    read("/api/clients", Needs::Viewer, false),
    read("/api/queries", Needs::Viewer, false),
    read("/api/stats/hourly", Needs::Viewer, false),
    read("/api/stats/top", Needs::Viewer, false),
    read("/api/tokens", Needs::Own, false),
    read("/api/accounts", Needs::Admin, false),
    read("/api/accounts/history", Needs::Admin, false),
    // The changes.
    change(
        Method::PATCH,
        "/api/server",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::PUT,
        "/api/server",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::PATCH,
        "/api/node",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::PUT,
        "/api/node",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::POST,
        "/api/revisions/{revision}/rollback",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/blocking/sources/{id}/refresh",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/blocking/sources/{id}/accept",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::PUT,
        "/api/blocking/state",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/cache/flush",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(Method::POST, "/api/zones", Needs::Operator, true, ZONE_BODY),
    change(
        Method::PATCH,
        "/api/zones/{id}",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::DELETE,
        "/api/zones/{id}",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/freeze",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/thaw",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/queries/redact",
        Needs::Operator,
        false,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/accounts",
        Needs::Admin,
        false,
        SMALL_BODY,
    ),
    change(
        Method::PATCH,
        "/api/accounts/{account}",
        Needs::Admin,
        false,
        SMALL_BODY,
    ),
    change(
        Method::DELETE,
        "/api/accounts/{account}",
        Needs::Admin,
        false,
        SMALL_BODY,
    ),
    change(
        Method::PUT,
        "/api/accounts/{account}/password",
        Needs::Own,
        false,
        SMALL_BODY,
    ),
    change(
        Method::DELETE,
        "/api/session",
        Needs::Own,
        false,
        SMALL_BODY,
    ),
    change(Method::POST, "/api/tokens", Needs::Own, false, SMALL_BODY),
    change(
        Method::DELETE,
        "/api/tokens/{token}",
        Needs::Own,
        false,
        SMALL_BODY,
    ),
];

/// The row of `method` on the path `template`. A `GET` row stands for `HEAD` as well.
pub fn row(method: &Method, template: &str) -> Option<&'static Route> {
    let method = if method == Method::HEAD {
        &Method::GET
    } else {
        method
    };
    ROUTES
        .iter()
        .find(|route| route.path == template && route.method == *method)
}

/// The guard of the role (`10-web-console/01-console-listener.md`, "The guards of every door").
///
/// A `route_layer`, so it runs after a route matched and before the extractors of its handler,
/// and it reads no body. It finds the row of the matched template and method. An open row passes.
/// For a protected row, it proves the caller from the headers and checks the role of the row: no
/// credential, or one that proves nobody, is 401, too many failures are 429, and a role too low
/// is 403. On the socket, the kernel's word counts for a row that takes it, where no credential
/// arrived, as ADR-025 says: a credential that arrives wins. The handler keeps its own check.
pub async fn role(
    axum::extract::State(state): axum::extract::State<crate::ApiState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    match admit(&state, &request) {
        Ok(()) => next.run(request).await,
        Err(problem) => problem.into_response(),
    }
}

/// Whether the role guard lets `request` through to its handler.
fn admit(state: &crate::ApiState, request: &axum::extract::Request) -> Result<(), Problem> {
    let extensions = request.extensions();
    let Some(door) = extensions.get::<Door>().copied() else {
        return Err(no_door());
    };
    let Some(route) = extensions
        .get::<axum::extract::MatchedPath>()
        .and_then(|matched| row(request.method(), matched.as_str()))
    else {
        // A route with no row is a defect of this table. Failing closed keeps it from serving
        // with no check.
        return Err(Problem::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "no-route-row",
            "The route has no row of what it needs",
            "this server has a route that the table of routes does not name, so it cannot tell \
             who may call it",
        ));
    };
    if route.needs == Needs::Open {
        return Ok(());
    }
    let headers = request.headers();
    if route.socket
        && matches!(route.needs, Needs::Viewer | Needs::Operator)
        && door == Door::Socket
        && extensions.get::<crate::Local>().is_some()
        && !crate::auth::presented(headers)
    {
        // The kernel's word stands for an operator (ADR-025), so it serves a row that needs a
        // viewer or an operator, and no other. A test holds the table to that as well.
        return Ok(());
    }
    let changes = if matches!(*request.method(), Method::GET | Method::HEAD) {
        crate::auth::Changes::No
    } else {
        crate::auth::Changes::Yes
    };
    let caller = crate::auth::caller(state, headers, crate::routes::now_seconds(), changes)?;
    match route.needs {
        Needs::Open | Needs::Viewer | Needs::Own => Ok(()),
        Needs::Operator => caller.may_write(),
        Needs::Admin => caller.may_manage_accounts(),
    }
}

/// The value of `Allow` for a path `template` of the router, such as `/api/zones/{id}`: the
/// methods of its rows, with `HEAD` after `GET`, or `None` for a template that no row names.
///
/// It takes the template that the router matched (`axum::extract::MatchedPath`), not the path of
/// the request, so it never has to guess which route a path reaches.
pub fn allow(template: &str) -> Option<String> {
    let mut methods: Vec<&str> = Vec::new();
    for route in ROUTES.iter().filter(|route| route.path == template) {
        methods.push(route.method.as_str());
        if route.method == Method::GET {
            methods.push(Method::HEAD.as_str());
        }
    }
    (!methods.is_empty()).then(|| methods.join(", "))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tadoru_core::Role;
    use tower::ServiceExt as _;

    /// A small router behind the role guard alone, as the task says: the guard is on no router of
    /// the API yet. Each handler answers `ran`, so an answer without it never reached a handler.
    fn guarded(state: crate::ApiState, door: Door) -> axum::Router {
        async fn ran() -> &'static str {
            "ran"
        }
        axum::Router::new()
            .route("/api/health", axum::routing::get(ran))
            .route("/api/server", axum::routing::get(ran).patch(ran))
            .route("/api/queries", axum::routing::get(ran))
            .route("/api/accounts", axum::routing::get(ran).post(ran))
            .route("/api/tokens", axum::routing::get(ran).post(ran))
            .route("/api/nothing", axum::routing::get(ran))
            .route_layer(axum::middleware::from_fn_with_state(state, role))
            .layer(axum::Extension(door))
    }

    /// The status of `method` on `path`, with the bearer `token` and, for the socket, the kernel's
    /// word, and whether the handler ran.
    async fn ask(
        router: &axum::Router,
        method: &str,
        path: &str,
        token: Option<&str>,
        local: bool,
    ) -> (StatusCode, bool) {
        let headers: Vec<(&str, String)> = token
            .map(|token| ("authorization", format!("Bearer {token}")))
            .into_iter()
            .collect();
        send(router, method, path, &headers, local).await
    }

    /// The status of `method` on `path` with `headers`, and whether the handler ran.
    async fn send(
        router: &axum::Router,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        local: bool,
    ) -> (StatusCode, bool) {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, value.as_str());
        }
        let mut request = request.body(Body::empty()).unwrap();
        if local {
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
        }
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, body.as_ref() == b"ran")
    }

    /// An open row needs nothing. A protected row with no credential is 401, and its handler
    /// never runs.
    #[tokio::test]
    async fn no_credential_is_401_on_a_protected_row() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = guarded(state, Door::Api);
        assert_eq!(
            ask(&router, "GET", "/api/health", None, false).await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&router, "GET", "/api/server", None, false).await,
            (StatusCode::UNAUTHORIZED, false)
        );
        assert_eq!(
            ask(&router, "PATCH", "/api/server", None, false).await,
            (StatusCode::UNAUTHORIZED, false)
        );
    }

    /// A role too low is 403, and the role of the row decides.
    #[tokio::test]
    async fn a_role_too_low_is_403() {
        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let router = guarded(state, Door::Api);
        let token = Some(viewer.as_str());
        assert_eq!(
            ask(&router, "GET", "/api/server", token, false).await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&router, "HEAD", "/api/server", token, false).await.0,
            StatusCode::OK,
            "a GET row stands for HEAD"
        );
        assert_eq!(
            ask(&router, "GET", "/api/tokens", token, false).await,
            (StatusCode::OK, true),
            "a viewer reads their own tokens"
        );
        assert_eq!(
            ask(&router, "PATCH", "/api/server", token, false).await,
            (StatusCode::FORBIDDEN, false)
        );
        assert_eq!(
            ask(&router, "GET", "/api/accounts", token, false).await,
            (StatusCode::FORBIDDEN, false)
        );

        let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
        let router = guarded(state, Door::Api);
        let token = Some(operator.as_str());
        assert_eq!(
            ask(&router, "PATCH", "/api/server", token, false).await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&router, "GET", "/api/accounts", token, false).await,
            (StatusCode::FORBIDDEN, false)
        );
    }

    /// Bad tokens reach the limit of their identifier, and the next one is 429.
    #[tokio::test]
    async fn too_many_bad_tokens_are_429() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = guarded(state, Door::Api);
        for _ in 0..10 {
            assert_eq!(
                ask(&router, "GET", "/api/server", Some("guess.wrong"), false).await,
                (StatusCode::UNAUTHORIZED, false)
            );
        }
        assert_eq!(
            ask(&router, "GET", "/api/server", Some("guess.wrong"), false).await,
            (StatusCode::TOO_MANY_REQUESTS, false)
        );
    }

    /// On the socket, the kernel's word counts for a row that takes it and for no other row, and
    /// only through the socket's door.
    #[tokio::test]
    async fn the_socket_counts_for_a_row_that_takes_it() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let socket = guarded(state.clone(), Door::Socket);
        assert_eq!(
            ask(&socket, "GET", "/api/server", None, true).await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&socket, "PATCH", "/api/server", None, true).await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&socket, "GET", "/api/queries", None, true).await,
            (StatusCode::UNAUTHORIZED, false),
            "the query log does not take the socket's word"
        );
        assert_eq!(
            ask(&socket, "GET", "/api/server", None, false).await,
            (StatusCode::UNAUTHORIZED, false),
            "a uid the policy refused carries no word"
        );

        let api = guarded(state, Door::Api);
        assert_eq!(
            ask(&api, "GET", "/api/server", None, true).await,
            (StatusCode::UNAUTHORIZED, false),
            "the word of the socket counts at its own door alone"
        );
    }

    /// A credential that arrives wins over the socket's word, so a bad one is refused there too.
    #[tokio::test]
    async fn a_credential_wins_over_the_socket() {
        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let socket = guarded(state, Door::Socket);
        assert_eq!(
            ask(&socket, "GET", "/api/server", Some("guess.wrong"), true).await,
            (StatusCode::UNAUTHORIZED, false)
        );
        assert_eq!(
            ask(&socket, "PATCH", "/api/server", Some(&viewer), true).await,
            (StatusCode::FORBIDDEN, false),
            "the viewer's token, not the socket, decides"
        );
    }

    /// A session cookie for the tester, whose forgery token is `the-forgery-token`.
    fn session(state: &crate::ApiState) -> String {
        let now = crate::routes::now_seconds();
        let (presented, whole) = tadoru_core::Presented::generate();
        let tester = state.auth.account_named("tester").unwrap().unwrap();
        let verifier = tester.verifier.clone().unwrap();
        assert!(
            state
                .auth
                .start_session(
                    &state::Session {
                        id: presented.id.clone(),
                        verifier: tadoru_core::hash_token(&presented.secret),
                        account: tester.id.clone(),
                        csrf: String::from("the-forgery-token"),
                        created_at: now,
                        expires_at: now + 600,
                    },
                    &verifier,
                )
                .unwrap()
        );
        format!("tadoru_session={}", whole.expose())
    }

    /// A change with a session cookie needs its forgery token, and a read does not. On the
    /// socket, the cookie wins over the kernel's word, so the forgery token is needed there too.
    #[tokio::test]
    async fn a_change_with_a_session_needs_its_forgery_token() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Operator);
        let cookie = ("cookie", session(&state));
        let forged = ("x-csrf-token", String::from("another"));
        let echoed = ("x-csrf-token", String::from("the-forgery-token"));
        let api = guarded(state.clone(), Door::Api);
        for (headers, want) in [
            (vec![cookie.clone()], (StatusCode::FORBIDDEN, false)),
            (vec![cookie.clone(), forged], (StatusCode::FORBIDDEN, false)),
            (vec![cookie.clone(), echoed.clone()], (StatusCode::OK, true)),
        ] {
            assert_eq!(
                send(&api, "PATCH", "/api/server", &headers, false).await,
                want
            );
        }
        for method in ["GET", "HEAD"] {
            assert_eq!(
                send(
                    &api,
                    method,
                    "/api/server",
                    std::slice::from_ref(&cookie),
                    false
                )
                .await
                .0,
                StatusCode::OK,
                "{method} needs no forgery token"
            );
        }

        let socket = guarded(state, Door::Socket);
        assert_eq!(
            send(
                &socket,
                "PATCH",
                "/api/server",
                std::slice::from_ref(&cookie),
                true
            )
            .await,
            (StatusCode::FORBIDDEN, false)
        );
        assert_eq!(
            send(&socket, "PATCH", "/api/server", &[cookie, echoed], true).await,
            (StatusCode::OK, true)
        );
    }

    /// An administrator passes an Admin row, and a viewer passes an Own row that changes their own
    /// credentials.
    #[tokio::test]
    async fn the_role_of_the_row_lets_its_callers_through() {
        let (_dir, state, _manager, admin) = crate::testing::served();
        let router = guarded(state, Door::Api);
        for method in ["GET", "POST"] {
            assert_eq!(
                ask(&router, method, "/api/accounts", Some(&admin), false).await,
                (StatusCode::OK, true),
                "{method} /api/accounts"
            );
        }

        let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
        let router = guarded(state, Door::Api);
        assert_eq!(
            ask(&router, "POST", "/api/accounts", Some(&operator), false).await,
            (StatusCode::FORBIDDEN, false)
        );

        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let router = guarded(state, Door::Api);
        assert_eq!(
            ask(&router, "POST", "/api/tokens", Some(&viewer), false).await,
            (StatusCode::OK, true)
        );
    }

    /// A route that the table does not name fails closed, and so does a router with no door.
    #[tokio::test]
    async fn a_route_with_no_row_or_no_door_fails_closed() {
        let (_dir, state, _manager, admin) = crate::testing::served();
        let router = guarded(state.clone(), Door::Api);
        assert_eq!(
            ask(&router, "GET", "/api/nothing", Some(&admin), false).await,
            (StatusCode::INTERNAL_SERVER_ERROR, false)
        );

        async fn ran() -> &'static str {
            "ran"
        }
        let doorless = axum::Router::new()
            .route("/api/health", axum::routing::get(ran))
            .route_layer(axum::middleware::from_fn_with_state(state, role));
        assert_eq!(
            ask(&doorless, "GET", "/api/health", None, false).await,
            (StatusCode::INTERNAL_SERVER_ERROR, false)
        );
    }

    #[test]
    fn allow_names_every_method_of_a_template_and_head_after_get() {
        assert_eq!(
            allow("/api/server").as_deref(),
            Some("GET, HEAD, PATCH, PUT")
        );
        assert_eq!(allow("/api/session").as_deref(), Some("POST, DELETE"));
        assert_eq!(
            allow("/api/zones/{id}").as_deref(),
            Some("GET, HEAD, PATCH, DELETE")
        );
        assert_eq!(allow("/api/accounts/history").as_deref(), Some("GET, HEAD"));
        assert_eq!(
            allow("/api/accounts/{account}").as_deref(),
            Some("PATCH, DELETE")
        );
        assert_eq!(allow("/api/zones/home"), None, "a path is not a template");
        assert_eq!(allow("/api/nothing"), None);
    }

    /// Each method of a path has one row, so no route says two things about what it needs.
    #[test]
    fn no_operation_has_two_rows() {
        for (at, route) in ROUTES.iter().enumerate() {
            assert!(
                !ROUTES[at + 1..]
                    .iter()
                    .any(|other| other.method == route.method && other.path == route.path),
                "{} {} has two rows",
                route.method,
                route.path
            );
        }
    }

    /// A route that reads no body reads none, and every change has a limit.
    #[test]
    fn a_read_takes_no_body_and_a_change_has_a_limit() {
        for route in ROUTES {
            if route.method == Method::GET {
                assert_eq!(route.body, 0, "{} {}", route.method, route.path);
            } else {
                assert!(route.body > 0, "{} {}", route.method, route.path);
            }
        }
    }

    /// The socket's word counts for a route that needs a role it can stand for, never for an
    /// open route or for one of an account's own credentials.
    #[test]
    fn the_socket_counts_for_viewer_and_operator_rows_alone() {
        for route in ROUTES.iter().filter(|route| route.socket) {
            assert!(
                matches!(route.needs, Needs::Viewer | Needs::Operator),
                "{} {} takes the socket and needs {:?}",
                route.method,
                route.path,
                route.needs
            );
        }
    }
}
