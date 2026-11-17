# The Tadoru Console Manual

This manual is for whoever uses the Tadoru console. It says what each page shows, how to do a task,
and what an error means. It assumes that you have a Tadoru server with its console turned on.

## The pages

| Page                                                            | Read it for                                                               |
| --------------------------------------------------------------- | ------------------------------------------------------------------------- |
| [Setting Up the First Administrator](setup.md)                  | The first account of a new server, with its setup token                   |
| [Logging In and Out](logging-in.md)                             | Log in, log out, and the end of your session                              |
| [Moving Around the Console](the-console.md)                     | The sidebar, the top bar, the blocking switch, the theme and error pages  |
| [The Overview](overview.md)                                     | The health of the server, the counts of the queries and the time range    |
| [The Query Log](query-log.md)                                   | The queries that the server answered, and their filters                   |
| [The Cache](cache.md)                                           | What the server keeps in its cache for one name (first draft)             |
| [The Server Log](server-log.md)                                 | The recent lines of the server log, by level and time (first draft)       |
| [The Blocklists](blocklists.md)                                 | Each blocklist, its state, its rules and its last read (first draft)      |
| [The Rules](rules.md)                                           | The names that you block or allow, and the patterns (first draft)         |
| [The Devices](devices.md)                                       | Each device, its group, and what each group blocks (first draft)          |
| [The Zones](zones.md)                                           | The local zones of the server, with their state and records (first draft) |
| [Search Lists](search-lists.md)                                 | Which list or rule blocks a name for a device (first draft)               |
| [The DNS Client](dns-client.md)                                 | Ask a DNS server one question, and read its answer (first draft)          |
| [The Settings](settings.md)                                     | The settings forms of `server.toml` and `node.toml`, and a save           |
| [The History](history.md)                                       | Every revision of the settings, and a rollback (first draft)              |
| [The Accounts](accounts.md)                                     | Make, change and remove accounts, and their tokens (first draft)          |
| [Your Account](your-account.md)                                 | Your own password and your own tokens (first draft)                       |
| [Running the Console from Its Source](local-development.md)     | Run the console with `pnpm dev` against a local server                    |
| [Building and Testing the Console from Its Source](building.md) | The tools, the checks, the build and the API types                        |

Start at [Setting Up the First Administrator](setup.md) on a new server, or at
[Logging In and Out](logging-in.md) on a server that has accounts. A page joins this table in the
release that adds the part of the console it describes.

## Contributing

Whoever changes the console reads the [README](../README.md) of the repository first. A change that
a user sees ships with its manual page in the same commit.

## License

Apache License 2.0, as `LICENSE` and `package.json` state.
