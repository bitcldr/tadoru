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
            .ok_or_else(|| {
                Problem::new(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "no-door",
                    "The request came through no door",
                    "the router of this request was built without its door, so the server cannot \
                     tell what to trust",
                )
            })
    }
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
