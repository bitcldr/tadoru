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
- [x] The build writes the SHA-256 of each inline script, and the pages load under the content
      security policy of `01-architecture.md`.
- [ ] A release workflow publishes the zip file and its SHA-256.

The release workflow and `pnpm release` exist, and a test makes sure that two runs give the same
zip file. The workflow did not run yet, because this repository has no git remote. So the last
criterion stays open until the first tag runs it.

## Features

1. `01-shell.md` - the layout, the sidebar, the top bar, the theme, the empty pages of the map.
2. `02-api-client.md` - the generated types, the client, the problem type, the contract check.
3. `03-session.md` - setup, login, logout, the forgery token in memory, the session context.
4. `04-feedback.md` - toasts, the question before an action, the loading, empty and error states.
5. `05-release.md` - the hashes of the inline scripts, the zip file, the release workflow.
