# The Single-Page App

## What

The console moves from a Next.js static export to a single-page app (SPA): one `index.html` that
loads the code, and a router in the browser that draws each page. Vite builds it, and TanStack
Router routes it. The build still writes `out/`, with `index.html`, `404.html` and
`csp-hashes.json`, so the server embeds it as before. The page of one zone moves to a path
address, `/zones/<id>/`. Every other address stays the same.

The maintainer decided the move on 2026-10-30, before more pages (ADR-045, ADR-047). The data side
of the move, TanStack Query and a client that Hey API generates, is in `07-server-state.md`.

## Why

The console uses no feature of Next.js that needs Next.js. Every page draws in the browser, and
the server already answers `index.html` for an unknown path. Next.js puts about four inline
scripts in each page. Their hashes bring the content security policy (CSP,
[MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)) to about 3.7 KB, close to the 4 KiB
warning of the server. Two more pages pass it. A proxy with a 4 KiB header buffer then refuses the
console files. A Vite build has no inline script, so the list of script hashes is empty, and it
does not grow with each page.

Several files and rules exist only to work around the export, and they go:

- The `<Suspense>` wrappers around `useSearchParams`.
- The rewrite of `/api` that only the dev server has.
- The build ID from git, and `scripts/inline-styles.ts`.
- The rule that a chart draws only after its data arrives.

The evaluation of 2026-10-30 measured the export: 147 files and 2.85 MiB in `out/`, of which about
0.9 MB is Next.js itself. A Vite build is about 2.0 MB.

## Routes

The move calls no new API route. It changes how the console reaches the server in development
only: the dev server of Vite forwards `/api` to `TADORU_API_URL`, as `next dev` does now.

The rules of the server for a console path already fit an SPA (server
`docs/10-web-console/01-console-listener.md`, `crates/console-files/src/files.rs`):

| Request                                     | Answer of the server             | What the console does                     |
| ------------------------------------------- | -------------------------------- | ----------------------------------------- |
| `/`, or a path with no `.` in its last part | 200, `index.html`                | The router draws the page, or "not found" |
| A path that ends in `/`, also with a `.`    | 200, `index.html`                | The same                                  |
| A file of the build, such as `/assets/a.js` | 200, that file                   | The browser runs or shows the file        |
| A path with a `.` in its last part, no file | 404, with the body of `404.html` | `404.html` is `index.html`, so the same   |

The server requires three files in each release: `index.html`, `404.html` and `csp-hashes.json`
(`crates/console-files/src/check.rs`, `REQUIRED`). The extension of each file of the build must
be in the table of file types of the server. The table holds `html`, `js`, `mjs`, `css`, `json`
and `txt`. It also holds `svg`, `ico`, `png`, `webp`, `woff2`, `woff` and `webmanifest`. A Vite
build writes only such files. It writes no source map, because `vite.config.ts` turns them off.

One rule of the server does not fit yet. `cache_control` in `crates/api/src/console.rs` marks only
a file under `_next/static/` as `immutable`. Vite writes its files with a hash in the name under
`assets/`. So until the server changes, the browser asks for each file of `assets/` again on each
load, and gets a 304. That costs one request per file and no bytes, so the move does not wait for
it. `docs/99-reference/server-requests.md` has the row. The console does not rename `assets/` to
`_next/static/` to get the header, because that name does not say what the build is.

## Design

### The stack

| Part                             | Version at 2026-10-30 | Job                                                             |
| -------------------------------- | --------------------- | --------------------------------------------------------------- |
| Vite                             | 8.3                   | The dev server and the build                                    |
| `@vitejs/plugin-react`           | 6.1                   | JSX and fast refresh in the dev server                          |
| `@tailwindcss/vite`              | 4.3                   | Tailwind 4, in place of `@tailwindcss/postcss`                  |
| TanStack Router                  | 1.170                 | `@tanstack/react-router`: routes, typed params, typed search    |
| `typescript-eslint`              | 8.72                  | Lint rules for TypeScript, in place of `eslint-config-next`     |
| `eslint-plugin-react-hooks`      | 7.1                   | The rules of hooks, and the rule against state set in an effect |
| `@tanstack/eslint-plugin-router` | 1.162                 | The order of the options of a route                             |
| `eslint-plugin-react`            | 7.37.5                | The recommended rules of React, such as `react/jsx-key`         |
| `eslint-plugin-jsx-a11y`         | 6.10.2                | The recommended rules of accessibility, at `error`              |
| `eslint-plugin-import`           | 2.32.0                | `import/no-anonymous-default-export`                            |

The lint keeps every rule that `eslint-config-next` gave, but the rules of Next.js. It turns on
`react/no-unknown-property` and `react/jsx-no-target-blank`, which that config turned off. So
it is stricter than before. Since task 14 of `docs/07-parity/07-audit-fixes.md`, it runs the whole
recommended set of `jsx-a11y`, an unused name is an error, and `pnpm lint` fails on a warning
(`eslint --max-warnings 0`).

React 19, TypeScript 6, Tailwind CSS 4, shadcn/ui on Base UI, TanStack Table and Virtual,
Recharts, Sonner, i18next and `date-fns` stay (ADR-001). `next`, `eslint-config-next`,
`next-themes`, `@tailwindcss/postcss` and `postcss.config.mjs` go.

The route table is code, in one file, with no generated route tree and no Vite plugin of the
router. Sixteen pages fit in a table of about 80 lines, and a reader sees every address in one
place. The plugin of the router splits code by file, and the console needs that for one page
only, the overview with Recharts. `lazyRouteComponent` does it by hand.

### The files

| File                                                             | Holds                                                                       |
| ---------------------------------------------------------------- | --------------------------------------------------------------------------- |
| `index.html`                                                     | The one page: `<title>`, the description, the icons, `/theme.js`, the entry |
| `vite.config.ts`                                                 | The plugins, the `@/` alias, the `/api` forward, the build options          |
| `app/main.tsx`                                                   | Starts i18next, makes the router, renders `RouterProvider`                  |
| `app/router.tsx`                                                 | The route table, the search rules of each route, the router options         |
| `app/root.tsx`                                                   | The root route: the providers, the error page, the "not found" page         |
| `app/globals.css`                                                | Tailwind and the tokens, as now                                             |
| `app/fonts.css`                                                  | The two `@font-face` rules                                                  |
| `public/theme.js`                                                | Sets the theme class before the first paint                                 |
| `public/favicon.ico`, `public/icon.svg`, `public/apple-icon.png` | The icons, as now in `app/`                                                 |
| `scripts/not-found.ts`                                           | Writes `out/404.html` as a copy of `out/index.html`                         |

The 16 page files of `app/(auth)/` and `app/(dashboard)/` go. Each one only renders a component
of `components/`, so the route table points at that component. The two layouts become
components: `components/shell/dashboard-frame.tsx` and `components/shell/auth-frame.tsx`. So do
the "not found" page and the error page, in `components/feedback/`. A task on Next.js moves them
first, with no change of behavior. `next.config.ts`, `next-env.d.ts` and `scripts/build-id.ts` go.

The build options of `vite.config.ts`: `outDir: "out"`, `sourcemap: false`, and
`assetsInlineLimit: 0`. Vite puts a small file into the CSS as a `data:` address by default. The
policy `default-src 'self'` refuses a font or an image from a `data:` address, so no file is
inlined.

The layers of `01-architecture.md` stay. `app/` holds the routes and the frame, and imports from
every layer below.

### The route table

The router uses `trailingSlash: "always"`, so each link ends in `/`, as now. A path without its
last `/`, such as `/settings/dns` typed by hand, matches the same route. `app/main.tsx` adds the
`/` to the address before the router starts, so a bookmark keeps one form. `withLastSlash` of
`lib/nav-target.ts` gives the new path. It leaves a path alone if its last part holds a `.`, as
the server does, so `/nothing.txt` keeps its address and shows "not found". A redirect of the root
route cannot do this. The router takes `/settings/dns` and `/settings/dns/` for one address, so it
does not change the address, and the redirect runs again without end.

| Page         | Route                 | Address before the move | Address after the move | Search parameters |
| ------------ | --------------------- | ----------------------- | ---------------------- | ----------------- |
| Overview     | `/`                   | `/`                     | `/`                    | `range`           |
| Query log    | `/queries/`           | `/queries/`             | `/queries/`            | `range`, `device` |
| Cache        | `/cache/`             | `/cache/`               | `/cache/`              | `name`, `server`  |
| Blocklists   | `/blocklists/`        | `/blocklists/`          | `/blocklists/`         | none              |
| Rules        | `/rules/`             | `/rules/`               | `/rules/`              | `tab`             |
| Devices      | `/devices/`           | `/devices/`             | `/devices/`            | none              |
| Zones        | `/zones/`             | `/zones/`               | `/zones/`              | none              |
| One zone     | `/zones/$id/`         | `/zones/zone/?id=<id>`  | `/zones/<id>/`         | `id`, old form    |
| DNS          | `/settings/dns/`      | `/settings/dns/`        | `/settings/dns/`       | `tab`             |
| This node    | `/settings/node/`     | `/settings/node/`       | `/settings/node/`      | `tab`             |
| Blocking     | `/settings/blocking/` | `/settings/blocking/`   | `/settings/blocking/`  | `tab`             |
| Accounts     | `/settings/accounts/` | `/settings/accounts/`   | `/settings/accounts/`  | none              |
| History      | `/settings/history/`  | `/settings/history/`    | `/settings/history/`   | `revision`        |
| Your account | `/account/`           | `/account/`             | `/account/`            | `tab`             |
| Login        | `/login/`             | `/login/`               | `/login/`              | `next`            |
| Setup        | `/setup/`             | `/setup/`               | `/setup/`              | none              |
| Not found    | any other path        | `404.html` of Next.js   | the "not found" page   | none              |

The table has 16 pages. The tree has two layout routes with no path of their own. `auth` holds
Login and Setup. `dashboard` holds the 14 other pages, and draws the frame: the sidebar, the top
bar, the contract line, the blocking switch and the leave guard. The frame waits for the read of
the session, as the dashboard layout does now (ADR-030).

Only the overview loads its code on demand, with `lazyRouteComponent`, because Recharts is about
390 KB. Every other page is in the main chunk. A second page with a large library gets the same
treatment.

### Path addresses

ADR-047 decides which value goes in the path. A page about one object takes the object from the
path, where the id cannot hold a `.`. A view of a page, such as a filter, a tab or a mark, stays in
the query string.

- One zone: `/zones/<id>/`. The id of a zone has lower-case letters, digits and hyphens, at most 40
  (server `GET /api/zones/{id}`). So it never holds a `.`, a `%` or a `/`, and the server never
  takes it for a file. No other route may sit at `/zones/<part>/`, because each such part can be
  the id of a zone, and a static route would hide that zone. So the shared keys go to
  `/settings/keys/`. The maintainer decided this on 2026-10-30.
- The cache keeps `?name=`. A name of the cache is a DNS name, such as `example.com.`, and the
  root is `.`. The server refuses a path segment `.`, and a segment with a `.` and no last `/` gets
  `404.html`. A name is also a place in a tree that the user moves through, not one object.
- The History page keeps `?revision=`. It marks one row of the list, and the page is still the
  list.
- `tab`, `range`, `device`, `server` and `next` are views or filters, so they stay.

A saved link of the old form, `/zones/zone/?id=<id>`, still works. The route `/zones/$id/` declares
`id` as an optional search parameter, for this case only. For the old address, the route gets the
path parameter `zone` and the search parameter `id`. Its `beforeLoad` then redirects with
`replace` to `/zones/<value>/`. A zone whose id is `zone` still opens at `/zones/zone/`, because
that address has no `?id=`. The rule is `oldZoneAddress(params, search)` in `lib/navigation.ts`,
with a test. The redirect keeps each bookmark and each link in a note. A `next` of the login page
with the old form follows the same redirect after the login.

`lib/navigation.ts` lists the page of a zone as a child of Zones by its pattern, `/zones/$id/`.
One rule in `lib/navigation.ts` matches a path to a pattern. `findPage`, `isCurrentItem` and
`nextPath` use it. So the sidebar marks Zones on the page of a zone, and a login can open it.

### Search parameters

The router reads and writes the query string as plain text, with `URLSearchParams`, from the
first task on the router. The default of TanStack Router reads a value as JSON where it can, so
`?revision=42` gives the number 42 and `?name=123` gives a number. The console sets `parseSearch`
and `stringifySearch` to plain text, so every value is a string, and an old link reads as before.

In the task of the path addresses, each route gets a `validateSearch` function. It gives only the
keys that the address holds. `overviewSearch` of `lib/polling/overview-range.ts` and `logSearch` of
`lib/polling/log-filters.ts` keep a range that the page knows, and leave out another one. `textKeys` of
`lib/nav-target.ts` keeps the other keys as text, such as `tab`, `name`, `revision` and `next`. A
key that is not in the address stays out of the object, and the page applies the default, such as
`parseRange` or `parseFilters`. So a link to a page never writes a default into the address, such
as `?range=24h`. A page reads `useSearch({ from })` of its route and gets a type. The one exception
is `hooks/use-address-tab.ts`: it serves the tabs of several routes, so it reads `tab` with
`useSearch({ strict: false })`. The router does not rewrite the address on the first load: a key
that a route does not read, and the order of the keys, stay as they are.

Some helpers of `lib/` make an address: `zoneHref`, `logHref`, `cacheHref`, `overviewHref`,
`deviceHref` and `historyHref`. Each one gives a link target: `{ to, params?, search? }`, as a
plain object with `as const`. The `NavLink` or `navigate` that takes it checks the target against
the route table, so `lib/` needs no type of the router. So `lib/` still imports no React and no
router code, and a test of `lib/` still runs in Node. The plan was an `import type` of the router.
The task found that the types of the router check the target at the call, so the import was not
needed.

### Navigation

In the first task, `components/nav/link.tsx` and `hooks/use-nav.ts` wrap the link and the hooks of
Next.js: a `NavLink` with `href`, `useNav()` with `push`, `replace` and `pathname`, and
`useNavSearch()` with the query string. The query string has a hook of its own. In the static
export, `useSearchParams` needs a Suspense boundary, and the layout, the sidebar, the top bar and
the setup page have none. The 29 files that import `next/link` or `next/navigation` move onto
them, with no change of behavior. A source scan, `tests/components/navigation-import.test.ts`,
fails when another file imports `next/link` or `next/navigation`. The scan of the task of the
scripts and the lint, which finds any import of `next`, replaces it.

`NavLink` keeps the rules of `onNavigate` of Next.js. It does not run for a click with Ctrl, Cmd
or Shift, for a middle click, or for a link with `target="_blank"` or `download`. It runs after
the `onClick` of the caller. Its `preventDefault` stops only the move inside the console, not the
default of the browser.

In the task of the router, the wrapper switches to TanStack Router, and `useNavSearch()` reads the
search of the router and can join `useNav()`, so each of those files stays as it is. The wrapper
then calls `onNavigate` only for a click of button 0 with no modifier key, on a link with no
`target`. A pure filter in `lib/` decided this, with a test. The task of the leave guard
removed the filter and `onNavigate`, because the router leaves such a click to the browser and
the blocker asks for every other one. No link of the console has
`download`, so `NavLinkProps` leaves it out. The wrapper turns the string `href` into a target with
`new URL(href, window.location.href)`, so an address with only a query string, such as `?tab=dns`,
stays on its page. `to` is its `pathname`, and `search` is `Object.fromEntries(searchParams)`, read
and written as plain text by `parseSearch` and `stringifySearch`. That task checks `/cache/?name=a%20b&server=1` by hand, so a space and a
number come through as the same text.

The router scrolls to the top after each move. A move that changes only the query string, such as
a tab, a range or a filter, passes `resetScroll: false`, so the page keeps its place. Since the
task of the path addresses, each such move passes it itself, because `hrefTarget` is gone. A link
of the sidebar, the logo and "Your account" pass it when they lead to the page that shows. A tab
opens through `useOpenTab` of
`hooks/use-address-tab.ts`, a replace of the router. The router also has `scrollRestoration:
true`, so Back and Forward bring a list back to its place. It keeps the positions in
`sessionStorage`. A position is no secret, so ADR-003 allows it. The router restores the place
when the page draws. A page that reads its data shows its loading state first, and that state is
shorter. So the place can stop at the end of the loading state.

The router marks an active link with `aria-current="page"`, the class `active` and `data-status`.
`NavLink` renders its own `<a>` with `useLinkProps`, and keeps the `aria-current` and the class of
the caller. So the sidebar still says that Zones is the parent of the page of a zone.

In the task of the path addresses, the files take `useNavigate`, `useSearch`, `useParams` and
`useLocation` of the router, and `hooks/use-nav.ts` and `hrefTarget` go. `NavLink` stays, typed as
the `Link` of the router, with a target in place of a string `href`. The `Link` of the router puts
`aria-current="page"` and `data-status` on an active link after the props of the caller, so the
caller cannot keep its own marks. A `/zones/` link is active on `/zones/<id>/`, so the sidebar
would say `"page"` for Zones there. The lint refuses the `Link` and `createLink` of the router in
every other file. Each move that changes only the query string passes `resetScroll: false` itself,
because no wrapper compares the paths now. The route table is a set of named routes, joined with
the object form of `addChildren`. An array of routes made in place lost the type of each path, so
a link took any string. `tests/types/routes.probe.tsx` holds a bad link of each kind under
`@ts-expect-error`, so `pnpm type-check` fails when the types go loose again.

### The leave guard

`UnsavedProvider` in `contexts/unsaved.tsx` keeps its count and its question "Leave this page?".
It moves from the `onNavigate` of the Next.js `Link` to `useBlocker` of the router, with
`withResolver: true`. The move is a task of its own, after the task of the router.

- `shouldBlockFn` blocks a move only while the count is not 0, and the path or a key that names
  what the page edits changes. Until the task of the path addresses, the page of a zone is
  `/zones/zone/?id=<id>`, so a move to another zone asks. The view keys `tab`, `range`, `device`,
  `name`, `server` and `revision` only change the view, and so does `setting` (ADR-064). So do
  `q`, `group`, `page` and `size`, the search, the group and the pages of the devices table (decision 487). A move that changes only them, such as
  another tab or another filter of the same page, does not ask. That is the behavior of today.
- A second Back or Forward can come while the question of the first is open. When it brings the
  address back to the page that shows, the first move ends with no move, and the history stays in
  step with the page.
- A Back that comes while the question of "Log out" is open does not win: "Leave" logs out, and
  the Back does not move.
- The Back and Forward buttons of the browser now ask too. Today they do not, because the App
  Router gives no hook for them. The maintainer approved this on 2026-10-30.
- `enableBeforeUnload: () => countRef.current > 0` asks before a reload or a close, in place of the
  `beforeunload` handler of today. The function reads the count at the time of the question, not at the
  time of the render.
- "Log out" still asks first, through `leave`, because a log out is no move of the router. The
  move to the login page after it passes `ignoreBlocker: true`.
- A move that code starts after an action, with nothing left to save, passes
  `ignoreBlocker: true`. The audit of the moves of today:

  | Place                                              | Move                                    | After the move                         |
  | -------------------------------------------------- | --------------------------------------- | -------------------------------------- |
  | `features/zones/use-records-save.ts:56`            | To the zones list, the zone is gone     | `ignoreBlocker: true`                  |
  | `features/zones/use-zone-change.ts:110` and `:142` | To the zones list, the zone is gone     | `ignoreBlocker: true`                  |
  | `features/zones/use-zone-change.ts:139`            | "Show in History" of a toast            | With a changed draft, the blocker asks |
  | `features/settings/form.tsx:68`                    | `leave(() => router.push(historyHref))` | No `leave`: the blocker asks once      |
  | `features/blocklists/page.tsx:261`                 | The same                                | No `leave`: the blocker asks once      |
  | `features/rules/page.tsx:197`                      | The same                                | No `leave`: the blocker asks once      |
  | `features/zones/use-remove-zone.ts:26`             | "Show in History" of a toast            | Blocker asks, no draft on the list     |
  | `features/cache/page.tsx:75` and `:79`             | A name to look up                       | Blocker asks, no draft on the page     |
  | `features/query-log/filters.tsx:91`                | A device filter                         | Blocker asks, no draft on the page     |
  | `useOpenTab` of `hooks/use-address-tab.ts`         | Another tab, a view key                 | Does not ask: a view key               |
  | `features/session/setup-page.tsx:65`               | To the login page                       | No blocker: no dashboard frame         |
  | The frame, after a 401 or a log out                | To the login page                       | `ignoreBlocker: true`                  |
  | The login page, after a login                      | To `next`                               | `ignoreBlocker: true`                  |

  With the blocker, `leave` and a push of the router ask twice. So the three toasts of "Show in
  History" drop `leave`, and the blocker asks once. `guardLink` goes, because every link now goes
  through the blocker.

- On a phone, the handler of a link no longer closes the sidebar after the move. The sidebar of
  the frame closes itself on the `onResolved` event of the router, when the address changed. So it
  closes only after the move goes ahead, and a stopped Back keeps it open. A tap on the page that
  shows makes no move, so its link closes the sheet itself.
- `Ask` closes the question before it runs its action. So "Cancel" calls `reset` of the blocker in
  a microtask, and after "Leave" that call does nothing.
- The pure rules are in `lib/leave-guard.ts`, with a test: `asksBeforeMove`, `samePlace` and
  `asksBeforeUnload`.

### The content security policy

The policy of the server stays: `default-src 'self'`, then `script-src 'self'` with the script
hashes, and `style-src 'self'` with the style hashes. Only the content of `csp-hashes.json`
changes.

- `script-src` is an empty list. Vite writes `<script type="module" src>` and no inline script.
  `scripts/csp-hashes.ts` keeps its scan of the HTML of `out/`, without its comments. An inline
  script, an event handler attribute or a `javascript:` address now stops the build, and the
  message names its file and its first 80 characters. The script gets no hash. So the policy
  never grows with a page.
- `style-src` keeps the SHA-256 of the CSS text of Sonner and of the empty string (ADR-017).
- `index.html` loads `/theme.js` with a plain `<script src>`, which `'self'` allows.
- `scripts/inline-styles.ts` goes. It read the prerendered HTML of each page, and the one
  `index.html` has no page in it. The source scan `tests/components/inline-style.test.ts` stays, so
  the console still writes no `style` attribute and no `<style>` element itself. Recharts sets its
  styles through the DOM, which the policy allows, so a chart can draw at once.

### The theme

`next-themes` draws its start script through React. React does not run a script that it renders
in the browser. So in an SPA the script does nothing, and the page shows the wrong theme for a
moment. The console replaces the library in a task on Next.js, before the router:

- `public/theme.js` (about 20 lines) runs in `<head>` before the first paint. It reads the key
  `theme` of `localStorage`, the key that `next-themes` uses now, so the choice of a user stays.
  The read is in a `try`, because a browser can refuse web storage. Then the script follows the
  system. It sets the class `dark` or `light` on `<html>`, and `style.colorScheme` through the DOM,
  which the policy allows. With no key, or `system`, it follows `prefers-color-scheme`.
- On Next.js, the root layout loads it with `<script src="/theme.js">`. The rule
  `@next/next/no-sync-scripts` refuses a script that blocks the page. One scoped
  `eslint-disable-next-line` turns it off for that line, with the reason "the theme must apply
  before the first paint". The line goes with Next.js.
- `lib/theme.ts` holds the rules, such as which class a choice gives, and `themeStore`. The store
  reads and writes the key, keeps in memory a choice that the browser refuses to store, sets the
  class, and tells its listeners after a choice, a choice in another tab, or a change of the
  system theme. It takes the parts of `window` that it uses, so a test in Node stands in for them.
- `contexts/theme.tsx` is a thin hook over the store. `useTheme()` gives `theme` and `setTheme`,
  for the user menu. The provider sets the class only after a change, because `public/theme.js`
  has set it before the first paint. It does not stop transitions during a switch.
- The theme is a preference, not a secret, so ADR-003 allows it in `localStorage`, as now. The scan
  for web storage gets one exception: the exact path `lib/theme.ts`. In it, only the key `theme`
  and the type of the stand-in of `localStorage` are allowed. A test of the scan fails on another
  key in that file, or on web storage in any other file. `public/` is outside the scan.
- The provider adds no `<style>` element, so ADR-017.3 holds.

### Fonts

`next/font/local` goes. `app/fonts.css` has two `@font-face` rules for the same two woff2 files of
the fontsource packages, with `font-display: swap` and the weights 200 to 800. The `url()` points
at the file in `node_modules`, and Vite copies it to `out/assets/` with a hash in its name. The
CSS variables `--font-atkinson` and `--font-atkinson-mono` keep their names, so `globals.css` and
the classes stay the same.

The plugin `preloadFonts` of `vite.config.ts` adds a `<link rel="preload" as="font">` for each of
the two files to `index.html` after the build, with the names that hold the hash. So the text does
not show in a fallback font first, as `next/font` did before. A `<link>` is no script, so the
policy needs no hash.

### i18n

No change to i18next. `app/main.tsx` imports `i18n/index.ts` before the first render, as
`components/providers.tsx` does now. The title and the description of `index.html` come from
`app.name` and `app.description` of `i18n/locales/en/common.json`, through `transformIndexHtml` in
`vite.config.ts`. So the English text stays in one file.

### Errors and "not found"

- The router sets `defaultNotFoundComponent` and `defaultErrorComponent` to the pages of the
  console in `components/feedback/`, with Tailwind classes and i18next strings. So no route ever
  draws a default page of the router. The root route uses the same two.
- An error in a page of the dashboard shows inside the frame, where the page was, with the
  sidebar and the top bar. Each route of the dashboard sets `errorComponent` to `FramedCrashPage`
  of `app/root.tsx`. The maintainer chose this on 2026-10-30. Everywhere else, such as the login
  page, the message fills the window.
- `app/main.tsx` catches an error before `RouterProvider` draws, such as a failed start of the
  router. It then puts one line of fixed text into `#root`, with no style attribute.
- `app/global-error.tsx` goes. An error in the root route itself draws the `errorComponent` of the
  root route. The router puts no inline style on it.
- ADR-045 supersedes point 4 of ADR-017. The rule behind it stays: no page of the console has a
  `style` attribute or a `<style>` element of its own.

### The dev server and the scripts

`vite.config.ts` reads `TADORU_API_URL` from `.env.local` with `loadEnv`, and forwards `/api` to it
with `server.proxy`. The browser sees one origin, as on `console_listen`. The variable has no
`VITE_` prefix, so Vite never puts it in the code of the browser.

| Script                                                | Before                                            | After                                                         |
| ----------------------------------------------------- | ------------------------------------------------- | ------------------------------------------------------------- |
| `pnpm dev`                                            | `next dev`                                        | `vite`                                                        |
| `pnpm build`                                          | `next build`, `csp-hashes.ts`, `inline-styles.ts` | `tsc --noEmit`, `vite build`, `not-found.ts`, `csp-hashes.ts` |
| `pnpm serve:csp`                                      | Serves `out/` with the policy                     | The same, with the fallbacks of the server                    |
| `pnpm api:types`                                      | `openapi-typescript`                              | Hey API (`07-server-state.md`)                                |
| `pnpm type-check`, `lint`, `format:check`, `test:run` | The same                                          | The same                                                      |

`pnpm build` runs `tsc` first, because Vite does not check types. `fileFor` of
`scripts/serve-csp.ts` copies the lookup of the server. It takes the path of the request as the
client sent it, cut at `?` or `#`, with no normalization, and uses it for the `/api` check too. It
finds a name in a table of the files of `out/`, with the case of each letter:

- A path that names a file gives the file.
- A path that ends in `/` and names no file gives `index.html`, also with a `.`, such as `/x.js/`.
- A path with a `.` in its last part, no last `/` and no file gives `404.html`, with the status 404.
- Any other path gives `index.html`.
- A path that the server refuses gives 400, such as `/a/../b`, `/a/%2e/b`, `/a\b` or `/a%2Fb`.

So `/x/../api/health` gives 400, and goes to no API. It also sends the policy as the server
writes it, with `object-src`, `base-uri` and `form-action`. A folder without its last `/` gets no
redirect, because `out/` has no folder with an `index.html`.

Vite names each chunk by a hash of its content, so two builds of one commit give the same `out/`.
The build ID of git goes with `scripts/build-id.ts`. The release zip of that time went later, with
decision 465 (ADR-071).

### Tests

- The tests of `lib/` and `scripts/` keep the test runner of Node, with type stripping. Vite
  changes nothing there.
- New tests: `tests/scripts/not-found.test.ts` (the copy), the inline script refusal in
  `tests/scripts/csp-hashes.test.ts`, and the fallbacks in `tests/scripts/serve-csp.test.ts`, with
  `/x.js/`, `/x.js` and `/zones/a/`. Also `tests/lib/theme.test.ts`, the scan exception of the
  theme, and the path rule and `oldZoneAddress` in `tests/lib/navigation.test.ts`.
- `tests/scripts/inline-styles.test.ts` and the test of `build-id.ts` go with their scripts.
- The source scans keep their folders, with `app` as it is now. A new scan,
  `tests/components/next-import.test.ts`, finds an import of `next` or `next/` anywhere, and
  `next` in `package.json`, so the old framework does not come back by mistake.
- The rules of the leave guard have `tests/lib/leave-guard.test.ts`. The rest is checked by hand,
  as "Testing" says.

### Steering files

The tasks change text that Zeus owns. `AGENTS.md` of this repository is not in git, and the
workspace `CLAUDE.md` is outside it. So each task lists the edits. When the task lands, Zeus makes them.

- The task of the router: step 8 of the reading list names the docs of Vite and TanStack Router in
  place of `node_modules/next/dist/docs/`. TanStack Router ships its guides in
  `node_modules/@tanstack/react-router/skills/`. The first line says "single-page app" in place of
  "static export". The hard rule of the static export becomes the rule of ADR-045. The line of
  `pnpm dev` in "Commands" names Vite. The workspace `CLAUDE.md` says "a Vite single-page app" in
  its table of repositories.
- The task of the scripts and the lint: the line of `pnpm build` in "Commands" names `tsc`,
  `vite build`, `404.html` and the refusal of an inline script. The block "This is NOT the Next.js
  you know" goes, after `next` goes, because `next dev` writes it back.
- The task of the path addresses: "Current phase" names the zones page again, after the move.

## Tasks

Each task is one commit that passes the five checks. The console works after each one. The
numbers in parentheses are the estimated changed lines, tests included.

- [x] Wrap the navigation of Next.js in `components/nav/link.tsx` and `hooks/use-nav.ts`, and move
      the 29 files onto them. No change of behavior. (about 200)
- [x] Replace `next-themes` with `contexts/theme.tsx`, `lib/theme.ts` and `public/theme.js`, still
      on Next.js, with the scoped exception of the storage scan and its test. (about 220)
- [x] Move the two layouts, the "not found" page and the error page into `components/`, still on
      Next.js. The page files of `app/` render them. No change of behavior. (about 200)
- [x] Build with Vite and route with TanStack Router, at the same addresses, with the plain-text
      search. Add `index.html`, `vite.config.ts`, `app/main.tsx`, `app/router.tsx`,
      `app/root.tsx`, `app/fonts.css` and `scripts/not-found.ts`. Switch the wrapper to the
      router, and keep the guard of the links on `onClick` until the next task. Remove the page
      files, `next.config.ts`, `next-env.d.ts` and the Suspense wrappers. Change the `dev` and
      `build` scripts, `tsconfig.json` and `components.json`. `eslint-config-next` stays until a
      later task. Update "The build" of `01-architecture.md` and `01-shell.md`, and list the
      steering edits for Zeus. (about 450)
- [x] Move the leave guard to `useBlocker`, with the audit of the moves, `enableBeforeUnload` and
      the close of the sidebar on a phone. Update "State" of `01-architecture.md`. (about 180)
- [x] Refuse an inline script in `scripts/csp-hashes.ts`, copy the lookup of the server into
      `scripts/serve-csp.ts`, and remove `scripts/inline-styles.ts` and `scripts/build-id.ts` with
      their tests. Replace `eslint-config-next` with `typescript-eslint`, `react-hooks` and the
      router plugin, and remove `next`. Update "The content security policy" of
      `01-architecture.md`, and the exit criterion of the hashes in `00-phase.md`. Update
      `05-release.md`, `06-typescript-style.md`, `04-doc-style.md` (the `build` type) and
      `manual/building.md`.
      List the steering edits for Zeus. (about 380)
- [x] Move the page of a zone to `/zones/$id/`, with `oldZoneAddress` and its redirect. Give each
      route its `validateSearch`. Make the address helpers of `lib/` give typed targets, move the
      files to the typed `Link` and `useNavigate`, and remove the wrapper. Update
      `05-page-map.md`, `06-serve/01-zones.md` (lines 224, 459 and 714), the addresses of
      `06-serve/02-zone-files-and-stubs.md`, and `manual/zones.md`. (about 420)
- [x] Name the sources of Tailwind, so the CSS of a build reads the code of the console alone:
      `@import "tailwindcss" source(none);` in `app/globals.css`, and one `@source` for each
      directory that the image copies (`app`, `components`, `contexts`, `features`, `hooks`, `i18n`
      and `lib`). Today Tailwind scans each file that git does not ignore, `tests/`, `docs/` and
      `manual/` too, which the image leaves out. A local build and a build with those three folders
      moved aside then give two CSS files and two digests of `out/` (found on 2026-11-10:
      `13db1dac331bbb3c` and `b1689b427c1b086c`). Classes that only a test holds, such as
      `font-[500]` of `tests/components/font-weight.test.ts` and `hover:opacity-[0.8]` of
      `tests/app/contrast.test.ts`, are the likely cause.
      As built: `index.html` is a source too. The other entries of the image, such as `public/`,
      `scripts/` and `vite.config.ts`, hold no class, so they are no source.
      `tests/app/tailwind-sources.test.ts` holds the `@source` list to the `!console/` entries of
      the root `.dockerignore`, and gives the reason for each entry that is no source. A build of
      both ways needs `node_modules/` and two full builds, so it is no unit test.
      `pnpm check:same-build` (`scripts/same-build.ts`) runs by hand. It builds a copy of the
      checkout and a copy of the files of the image, with the Node of the machine. Then it
      compares the two `out/` folders and digests. CI is to run it in a later console job (decision 471). The
      checkout gave `13db1dac331bbb3c` before the change. The files of the image gave
      `9873d49b8678a342` before and after it, and the checkout now gives the same. So the CSS of the
      image does not change. The CSS of the checkout loses 15 rules, such as `font-bold`, `shadow`,
      `transform` and `max-w-5xl`. Each one came from a test, a doc or a comment alone. No code uses
      it as a class.

## Testing

The checks by hand run against a live server, in both themes and at 360 px. They run once with
`pnpm dev`, and once with `pnpm build` and `pnpm serve:csp`.

- Each page of the route table opens from the sidebar, from a typed address with and without its
  last `/`, and after a reload.
- `/zones/zone/?id=<id>` opens the zone on a cold load, in a new tab, and the address bar shows
  `/zones/<id>/`. A missing zone shows the state of a zone that is gone. `/nothing/` and
  `/nothing.txt` show "not found".
- A link to a page with its default view writes no search parameter into the address.
- The leave guard, with a change in a settings form and in the draft of a zone: a link of the
  sidebar, the logo, the user menu, "Log out", the Back button, the Forward button, a reload and a
  close each ask once. "Show in History" asks once. A change of tab on the same page does not ask.
  "Leave" goes on, and "Cancel" keeps the page, the address and the field. With no change, nothing
  asks, a reload too. A move after a save does not ask. A 401 and "Log out" open the login page
  with no question. On a phone, the sidebar closes after a move, and stays open after "Cancel". Back
  from one zone to another with a draft asks. A Forward while the question of a Back is open
  keeps the address and the page in step, and the next Back still asks.
- The theme: a reload in the dark theme shows no light frame first. The choice of a user from
  before the move stays. A browser that refuses web storage shows the theme of the system.
- A switch of tab, and a refusal in another tab, keep the place of the page on a long settings
  page at 360 px. Back from a page to a long list brings the list back to its place.
- On the page of a zone, the sidebar marks Zones with `aria-current="true"`, the parent, not
  `"page"`.
- The browser console shows no CSP refusal on any page, on `pnpm serve:csp`.
- `out/csp-hashes.json` has an empty `script-src` list. `out/404.html` is the same as
  `out/index.html`. `out/assets/` holds the fonts, and no CSS holds a `data:` address. Two builds of
  one tree give the same digest of `out/` in the line of the server build.
- `just build-all` builds the server with this console, and it serves each address of the table.
