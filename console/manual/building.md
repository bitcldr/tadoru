# Building and Testing the Console from Its Source

Use this page to build the console, run its checks, and make the zip of a release. To run the
console against a server while you change it, read
[Running the Console from Its Source](local-development.md).

## What you need

- `mise`, which installs the versions of Node and pnpm that `mise.toml` names.
- A clone of the console repository.

## Install the tools and the packages

Run these commands once, in the folder of the console:

```bash
mise install
pnpm install --frozen-lockfile
```

## Run the checks

All five checks must pass before each commit:

```bash
pnpm type-check
pnpm lint
pnpm format:check
pnpm test:run
pnpm build
```

- `pnpm lint:fix` fixes what the linter can fix.
- `pnpm format` writes the format of every file.
- `pnpm test:run` runs the tests in Node with the time zone set to UTC.

## Build the console

```bash
pnpm build
```

The build checks the types, and writes the console to `out/`: one page, `index.html`, its copy
`404.html`, and the files of `assets/`. It also writes `out/csp-hashes.json`, which holds the
SHA-256 hashes of the styles that the server allows in its content security policy. If a page of
`out/` holds an inline script, an event handler attribute such as `onload`, or a `javascript:`
link, the build stops. The policy of the server refuses each of them.

To open the build with the policy of the server, run this command. Set `TADORU_API_URL` to the
address of a server, as on [Running the Console from Its Source](local-development.md):

```bash
TADORU_API_URL=http://127.0.0.1:8080 pnpm serve:csp
```

The console is then at `http://127.0.0.1:3100/`. Set `PORT` to use another port. Each address
of a page, such as `http://127.0.0.1:3100/settings/dns/`, opens that page, as on the server. A
missing file, such as `/nothing.txt`, gets the status 404.

## Make a release

```bash
pnpm build
pnpm release
```

`pnpm release` writes the zip of `out/` and its SHA-256 sum to `dist/`. A build of the server pins
that sum.

A tag such as `v0.1.0` on GitHub starts the release workflow. The tag must be the version in
`package.json`. The workflow runs the checks and builds two times. If the two sums differ, it stops.
Otherwise, it publishes the zip and its sum. A tag with a suffix, such as `v0.1.0-alpha.1`, makes
a pre-release.

## Read the API types again

The types of the API come from the OpenAPI document of the server. After the server changes, read
them again in two steps:

```bash
pnpm api:fetch
pnpm api:types
```

1. `pnpm api:fetch` reads the document of a running server into `tests/fixtures/openapi.json`. It
   reads the address in `TADORU_OPENAPI`. Without it, the command reads
   `http://127.0.0.1:8080/api/openapi.json`. If the answer is not 200, or is not an OpenAPI
   document, the command stops and keeps the old file.
2. `pnpm api:types` writes the client and the types to `lib/api/gen/`, from that file only.
