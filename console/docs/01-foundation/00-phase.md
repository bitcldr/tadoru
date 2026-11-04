# Phase 01: Foundation

## Goal

A user can log in to a running Tadoru, move between empty pages in the shell, and log out. A
release of the console is a zip file that the server can embed.

## Exit criteria

- [x] The shell works: the sidebar with the groups of the page map, the top bar, the theme, and the menu on a
      narrow screen.
- [x] Setup and login work against a running server, and a 401 opens the login page.
- [x] The API client sends every request through one function, with the types generated from the
      OpenAPI document.
- [x] The console reads the contract number of the API at start, and shows a mismatch.
- [x] The build stops on an inline script, writes the SHA-256 of the styles of Sonner, and the
      pages load under the content security policy of `01-architecture.md`.
- [ ] A release workflow publishes the zip file and its SHA-256.
- [x] The console is a Vite single-page app with TanStack Router. `out/` holds `index.html`,
      `404.html` and `csp-hashes.json`, and `script-src` has no hash (ADR-045). The build of
      `package.json` and `app/router.tsx` do it. `tests/build.test.ts` holds the order of the
      build and `outDir`. `tests/scripts/not-found.test.ts`, `tests/scripts/csp-hashes.test.ts`
      and `tests/components/next-import.test.ts` hold the files and the empty `script-src`.
- [x] The page of a zone is `/zones/<id>/`, and an old address of a zone redirects to it (ADR-047).
      The route `zones/$id` of `app/router.tsx` throws the redirect of `zoneRedirect` of
      `lib/navigation.ts`. `tests/lib/navigation.test.ts` holds the target, that it is not sent on
      again, and that the route throws it. `tests/features/zones/header.test.ts` holds the link.
- [ ] Every read and change of the server goes through TanStack Query, on a client that Hey API
      generates (ADR-046). The count of the new rows of the query log is the planned exception
      (ADR-053).
- [x] The code sits in a folder per feature, and the lint refuses an import from one feature into
      another, or from the core into a feature (ADR-048).

The release workflow and `pnpm release` exist, and a test makes sure that two runs give the same
zip file. The workflow did not run yet, because this repository has no git remote. So the last
criterion stays open until the first tag runs it.

Every route function calls the generated client through `call`, but some reads and changes do
not go through TanStack Query yet. So the criterion of ADR-046 stays open. The reads are the
setup state (`features/session/use-setup-view.ts`), the revisions of a settings form
(`features/settings/use-settings-form.ts`), the difference of a rollback
(`features/history/roll-back.tsx`), the devices that the query log offers
(`features/query-log/filters.tsx`) and the zone before its removal
(`features/zones/use-remove-zone.ts`). The changes are the login, the setup and the log out,
which "The session" of `07-server-state.md` names as mutations. Its last task lines move them.
One read stays outside a query function by design: the count of the new rows of the query log
(ADR-053). The criterion holds with that exception once those task lines are done.

## Features

1. `01-shell.md` - the layout, the sidebar, the top bar, the theme, the empty pages of the map.
2. `02-api-client.md` - the generated types, the client, the problem type, the contract check.
3. `03-session.md` - setup, login, logout, the forgery token in memory, the session context.
4. `04-feedback.md` - toasts, the question before an action, the loading, empty and error states.
5. `05-release.md` - the hashes of the inline scripts, the zip file, the release workflow.
6. `06-single-page-app.md` - the move from Next.js to Vite and TanStack Router, and the path
   address of a zone.
7. `07-server-state.md` - TanStack Query for the answers of the server, and the client that Hey
   API generates.
8. `08-feature-folders.md` - a folder per feature, the shared core, and the lint rule of the
   layers.

On 2026-10-30, the maintainer decided to move the console off Next.js before more pages. So
features 6 and 7 come back into this phase after it was almost done. They come before the next
task of every other phase, and feature 6 comes before feature 7.

On the same day, the maintainer decided to move the code into a folder per feature (ADR-048).
Feature 8 runs after task 4 of feature 7, and before its task 5.
