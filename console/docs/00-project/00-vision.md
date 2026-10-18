# Tadoru Console: Vision

## What

The console is the web interface of Tadoru, a DNS and DHCP server in Rust. Its repository is
`bitcldr/tadoru`. The console is a static web application. Tadoru embeds the files in its binary
and serves them on its own listener, `console_listen`. The browser then calls the management API
of the same server. The console holds no state of its own.

## Who it is for

One person who runs DNS for a home or a small office. The user is an expert, and the console hides
nothing from them. The experience of using the console still comes first. They open the
console to answer a question:

- Is the server healthy?
- What does this device ask for, and what was blocked?
- Did my change take effect, and can I undo it?

## Goals

1. Answer "is it healthy" on the first screen.
2. Make every change through the API of the server, with the same rules as the command line. The
   console adds no write path and no store.
3. Show only what is true. A page whose write route does not exist is read-only, and a control
   that cannot work is not shown.
4. Work on a phone at 360 px wide, with a keyboard, and in a light or a dark theme.
5. Ship inside the server binary, with a strict content security policy and no request to another
   origin.

## Non-goals (for now)

- A text editor for the TOML files. Configuration is edited in forms only (ADR-008).
- A live stream of queries. The console polls while the tab is visible (ADR-009).
- A switch between a basic mode and an expert mode (ADR-012).
- Translations. Every string goes through i18next, and English is the only language.
- A console that manages several unrelated servers. A cluster is one server to the console
  (ADR-005).

## What the console learned from others

| Product              | What we took                                                                             | What we did not take                                                                  |
| -------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| RustFS               | The static export embedded in the binary, a listener of its own, a switch to turn it off | Secrets in `localStorage`, request signing in the browser, an unpinned "latest" build |
| The reference server | Log in to one node of a cluster, and a node selector that the server forwards            | Its look                                                                              |
| A common blocker     | The overview of query rate and blocked share                                             | A flat list of pages                                                                  |
