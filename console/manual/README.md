# The Tadoru Console Manual

This manual is for whoever uses the Tadoru console. It says what each page shows, how to do a task,
and what an error means. It assumes that you have a Tadoru server with its console turned on.

## The pages

- [Setting Up the First Administrator](setup.md): make the first account of a new server with its
  setup token.
- [Logging In and Out](logging-in.md): log in, log out, and what the console does at the end of
  your session.
- [Moving Around the Console](the-console.md): the sidebar, the top bar, the blocking switch,
  the user menu and the theme, the contract line, and the error pages.
- [The Overview](overview.md): the health of the server, the counts of the queries, the time
  range, and how to pause the reads.
- [The Query Log](query-log.md): the queries that the server answered, how to filter them by time
  and by device, and what each error means.
- [The Cache](cache.md): what the server keeps in its DNS cache for one name, the names below it,
  and what each error means. This page is a first draft.
- [The Blocklists](blocklists.md): each blocklist of the server, its state, its rules and its last
  read, and what each error means. This page is a first draft.
- [The Devices](devices.md): each device that the server names, its group, and what each group
  blocks. The page only shows them, because the server cannot change devices from the console
  yet. This page is a first draft.
- [The Settings](settings.md): how a settings form works, its tabs, "Read again" with changes,
  the DNS page with the settings of `server.toml`, the privacy settings among them, and the This
  node page with the settings of `node.toml`.
- [The History](history.md): every revision of the settings files, who made it and its state, the
  link from a save, and how an operator or an administrator rolls back. This page is a first
  draft.
- [The Accounts](accounts.md): every account of the server, its role and its password, how an
  administrator makes, changes and removes accounts, the tokens of every account, and the history
  of the accounts. This page is a first draft.
- [Your Account](your-account.md): your name and role, how you change your own password, and how
  you make and revoke your own tokens. This page is a first draft.
- [Running the Console from Its Source](local-development.md): run the console on your computer
  with `pnpm dev` against a local Tadoru, with `socat` to reach the socket of the server.

A page joins this list in the release that adds the part of the console it describes.
