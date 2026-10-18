# Phase 01: Foundation

## Goal

A user can log in to a running Tadoru, move between empty pages in the shell, and log out. A
release of the console is a zip file that the server can embed.

## Exit criteria

- [ ] The shell works: the sidebar with the groups of the page map, the top bar, the theme, and the menu on a
      narrow screen.
- [ ] Setup and login work against a running server, and a 401 opens the login page.
- [x] The API client sends every request through one function, with the types generated from the
      OpenAPI document.
- [ ] The console reads the contract number of the API at start, and shows a mismatch.
- [ ] The build writes the SHA-256 of each inline script, and the pages load under the content
      security policy of `01-architecture.md`.
- [ ] A release workflow publishes the zip file and its SHA-256.

## Features

1. `01-shell.md` - the layout, the sidebar, the top bar, the theme, the empty pages of the map.
2. `02-api-client.md` - the generated types, the client, the problem type, the contract check.
3. `03-session.md` - setup, login, logout, the forgery token in memory, the session context.
4. `04-feedback.md` - toasts, the question before an action, the loading, empty and error states.
5. `05-release.md` - the hashes of the inline scripts, the zip file, the release workflow.
