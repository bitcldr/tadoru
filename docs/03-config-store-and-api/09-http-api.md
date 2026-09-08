# The HTTP API

## What

A REST interface at `/api/v1` for reading and changing everything the server
does, with a published OpenAPI schema. Resources are grouped the way the
configuration is grouped, not flattened into one settings blob. It listens on a
Unix domain socket by default, and on a TCP address when an operator asks.

## Why

The command-line interface and hand editing both need somebody at a shell. An
API is what lets a web interface exist in phase 08, what lets a deployment tool
apply a configuration, and what lets a monitoring system ask a question without
parsing log lines.

Publishing a schema rather than documenting endpoints by hand is the difference
between an interface people can generate a client for and one they have to read
about. It also fails loudly when the code and the documentation disagree, which
prose cannot.

## Spec

No RFC beyond HTTP itself. These rules are ours.

### Resources are grouped, not flattened

One endpoint returning every setting is easy to write and bad to use: a client
that wants to change one thing sends back everything, including the parts it did
not understand, and the parts it did not understand are the ones that get lost.

So the resources follow the files:

| Path                          | Holds                                     |
| ----------------------------- | ----------------------------------------- |
| `/api/v1/server`              | Resolver, forwarders, cache policy        |
| `/api/v1/node`                | Listen addresses, interfaces, services    |
| `/api/v1/blocking`            | Blocklist sources and rules               |
| `/api/v1/clients`             | Client identities, groups, policies       |
| `/api/v1/zones`               | Zones, and `/zones/{id}/records`          |
| `/api/v1/users`               | Identities and roles, never credentials   |
| `/api/v1/revisions`           | The generation history and rollback       |
| `/api/v1/queries`             | The query log (`11-query-log.md`)         |
| `/api/v1/stats`               | Aggregates (`13-stats.md`)                |
| `/api/v1/health`              | Liveness, the running revision, failures  |

### A change carries the revision it was made against

`PUT` and `PATCH` take the revision the client last read, in an `If-Match`
header carrying the revision as the entity tag. The command write path turns a
stale one into a conflict (`04-command-write-path.md`), and the API returns 409
with the current revision.

A client that means to overwrite omits the header. That is the same choice the
command path offers, spelled the way HTTP spells it.

### Creating and deleting, not only setting

`PUT` and `PATCH` change a resource that exists. A zone has to be made and
unmade, and phase 04's local records are a file that did not exist before.

So `POST` to a collection creates (`POST /api/v1/zones`), `DELETE` removes, and
both become the payloads `04-command-write-path.md` carries. Review found the
first version had neither, and that phase 04 would have needed them immediately.

A request that changes more than one file becomes one `Batch` command and one
revision: adding a zone writes its `zone.toml` and its `records.zone` together
or not at all.

### Every mutation carries an idempotency key

An `Idempotency-Key` header becomes the command identifier. A client that
retries after a timeout gets the first attempt's answer rather than applying the
change twice, which is the property `04-command-write-path.md` builds and this
is how a client asks for it.

### The socket comes first

The default listener is a Unix domain socket in the runtime directory, mode
0660, owned by the service group. That makes the default reachable by a local
administrator and by nothing on the network.

A TCP listener is configuration, and turning it on without authentication
configured is refused rather than warned about. The failure mode being avoided
is a management API on 0.0.0.0 that somebody meant to put behind a proxy.

### Behind a proxy, the client address comes from the proxy

`X-Forwarded-For` is trusted only from addresses an operator listed as proxies,
and ignored from everywhere else. An unconditioned trust of that header lets any
client claim any address, which matters here because the audit log records who
made a change.

### Errors are a problem document

`application/problem+json` (RFC 9457), carrying the setting and the line from
`ConfigError` where there is one. A validation failure that reaches a person
through a web interface has to say which field, and a bare 400 cannot.

## Design

Crate: a new `api` crate, with `axum` and `utoipa`.

```rust
/// Everything a handler needs. Cheap to clone: three pointers.
#[derive(Clone)]
pub struct ApiState {
    config: Arc<ConfigManager>,
    live: Arc<Live>,
    stores: Stores,
}
```

Handlers do three things: check the caller's permission, turn the request into a
`Command`, and submit it. No handler writes a file or a database row directly,
which is what keeps the single-writer rule true rather than aspirational.

### The schema is generated from the handlers

`utoipa` derives the OpenAPI document from the types the handlers use, and the
document is served at `/api/v1/openapi.json`. A test asserts it is generated,
parses, and covers every route: a route without a schema entry is a route nobody
outside can discover.

### Reads come from the snapshot, not from the files

A `GET` answers from the published snapshot (`07-hot-reload.md`), which is what
the server is running. Reading the files would answer what is on disk, and the
two differ for the moment between a write and its activation, which is exactly
when somebody is watching.

### Long reads do not block writes

The query log and the statistics endpoints read `telemetry` through its
read-only connection, on a blocking thread. A dashboard asking for a month of
history must not delay a configuration change.

## Tasks

- [ ] `api` crate with `axum`, and `ApiState` holding the manager, the snapshot
      and the stores.
- [ ] Unix domain socket listener in the runtime directory, mode 0660.
- [ ] Optional TCP listener, refused when authentication is not configured.
- [ ] The resource groups above, `GET` for each.
- [ ] `POST` to a collection to create, `DELETE` to remove, both as commands.
- [ ] A multi-file change becomes one `Batch` and one revision.
- [ ] `PUT` and `PATCH` turning into `Set` and `ReplaceFile` commands.
- [ ] `If-Match` as the revision, and 409 with the current one on a conflict.
- [ ] `Idempotency-Key` as the command identifier.
- [ ] `/revisions` with the history, and `POST /revisions/{n}/rollback`.
- [ ] `/health`: liveness, the running revision, and the last failure.
- [ ] Problem documents (RFC 9457) carrying the setting and the line.
- [ ] `utoipa` schema at `/api/v1/openapi.json`.
- [ ] `X-Forwarded-For` honoured only from configured proxy addresses.
- [ ] A request body size limit and a request timeout.

## Testing

- **Every route is in the schema.** Walk the router and assert each path has an
  entry. This is the test that catches an endpoint added without documentation.
- **A stale `If-Match` is 409**, carrying the current revision, and the file is
  unchanged.
- **A repeated idempotency key applies once**, and the second response matches
  the first.
- **A TCP listener without authentication is refused at startup**, naming the
  setting to fix.
- **`X-Forwarded-For` from an unlisted address is ignored**, and the audit row
  records the real peer.
- **A read reflects the snapshot.** Change a setting, and assert the `GET`
  answers the new value only after activation.
- **A problem document names the field** for a validation failure.
- **Creating a zone is one revision**, holding both of its files.
- **The socket is 0660** and refuses a connection from another user, on Linux.

## References

- RFC 9457 (problem details for HTTP APIs).
- `04-command-write-path.md` - what every mutation becomes.
- `07-hot-reload.md` - what every read answers from.
- `10-auth-tokens.md` - who is allowed to call these.
- [axum](https://docs.rs/axum/), [utoipa](https://docs.rs/utoipa/).
