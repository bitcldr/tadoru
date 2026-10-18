# Architecture

## Where the console runs

Tadoru serves the console. The console has no server of its own.

```
browser ── https://host:console_listen ──> Tadoru
             /            the console files, embedded in the binary
             /api/*       the same API routes as api_listen
```

- `console_listen` in `node.toml` serves the console files and the API routes. The browser calls
  `/api` on the origin of the page, so the console needs no CORS (cross-origin resource sharing).
- `api_listen` serves the API alone, for scripts and other tools.
- An empty `console_listen` binds no port and serves no console file. Each node decides in its own
  `node.toml`.
- A Tadoru build without its `console` Cargo feature has no console files.

The server records this in an ADR of its own repository. The console follows it (ADR-004).

## The build

`pnpm build` writes a static export to `out/`. The release workflow of this repository packs `out/`
into a zip file and publishes it with its SHA-256. The Tadoru repository keeps the version and the
digest in a file, and its release workflow downloads that exact file. A new console in the server
is a commit in the server repository.

The export has these limits, because nothing runs on a server except Tadoru:

- No route handlers, no server actions, no middleware, no rewrites in a build.
- No dynamic route segment such as `[name]`. A page about one object reads the object from the
  query string: `/devices/edit/?id=7`.
- Paths end in `/` (`trailingSlash`), and the base path is empty. Tadoru serves the files at `/`.
- Images are not optimized at build time.

`next.config.ts` turns the export on for a build only. In development it forwards `/api` to
`TADORU_API_URL` instead, so the browser still sees one origin.

## The content security policy

Tadoru sends `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`. A Next.js
export puts inline scripts in each page. So the build writes the SHA-256 of each inline script to a
file beside the pages, and the server adds the hashes to `script-src`. Sonner adds one `<style>`
element with fixed CSS text. The build writes its SHA-256 to the same file, and the server adds it
to `style-src` (ADR-017). The file also holds the SHA-256 of the empty string, because Sonner adds
the element empty and adds the text after. The console never writes a `style` attribute or a `<style>` element
itself. It never uses `'unsafe-inline'`, `'unsafe-hashes'` or `'unsafe-eval'`, and it loads no
script, style or font from another origin.

## Layers of the code

| Layer         | Holds                                                            | Imports from           |
| ------------- | ---------------------------------------------------------------- | ---------------------- |
| `app/`        | Routes and layouts. A page composes components and hooks         | Every layer below      |
| `components/` | UI. `components/ui/` holds the shadcn primitives                 | `hooks/`, `lib/`       |
| `hooks/`      | Data hooks: one hook per resource, with polling                  | `contexts/`, `lib/`    |
| `contexts/`   | The session, the selected node                                   | `lib/`                 |
| `lib/api/`    | The API client and the types generated from the OpenAPI document | Nothing of the console |
| `lib/`        | Pure helpers: formats, the feedback helpers, `cn`                | `lib/` only            |

Only `lib/api/` calls `fetch`. A component never calls the API itself.

## How a request travels

1. A hook asks `lib/api/` for a resource, with the selected node where the route is per node.
2. The client sends the request to `/api` on the same origin, with the cookie of the session. A
   change also sends `x-csrf-token`, and `If-Match` where the route takes a revision.
3. The answer is typed by the generated schema. A failure is a problem document
   (`application/problem+json`), and the client turns it into one error type.
4. A 401 ends the session in the console and opens the login page. A 403 shows that the role does
   not allow the action.

## State

- The server is the only source of truth. The console keeps a copy of what it read, with the time
  of the read, and reads again after a change.
- The session is a cookie that the browser cannot read (`HttpOnly`). The forgery token is in memory
  only. Nothing secret goes to `localStorage` or `sessionStorage`.
- `localStorage` holds preferences only: the theme, and whether polling is paused.

## Clusters

The user logs in to one node. A per-node page (cache, query log, statistics, health) has a node
selector, and the request names the node. The logged-in node forwards the request to that node, as
the account that is logged in. The browser never talks to a second node (ADR-005).
