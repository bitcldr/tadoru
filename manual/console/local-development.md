# Running the Console from Its Source

Use this page to run the console on your own computer, against a Tadoru server that runs on the
same computer. The console then reloads as you change its code. A server built with the feature
`console` serves the console itself on `console_listen`, so you need these steps only to work on
the console.

## What you need

- A Tadoru server that runs on this computer. Its API listens on a Unix socket, `api.sock`, in its
  [runtime root](../server/glossary.md#runtime-root), the directory that holds the socket of the server. `--runtime-dir` names that
  directory ([The command line](../server/cli.md)).
- `mise`, which installs the versions of Node and pnpm that the console needs.
- `socat`, which connects a TCP port to the socket of the server. On a Mac, install it with
  Homebrew: `brew install socat`.

## Steps

1. Start the Tadoru server, and name its runtime root. For example, at the root of the repository:

   ```bash
   cargo run -p tadoru -- --data-dir ./data --runtime-dir ./data/run
   ```

2. In a terminal, connect the port 8080 to the socket of the server. Use the path of the socket on
   your computer:

   ```bash
   socat TCP-LISTEN:8080,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:./data/run/api.sock
   ```

   The path in this example is relative to the root of the repository, so run the command there. Keep this terminal open while you work.

3. In `console/`, the folder of the console in the Tadoru repository, copy `.env.example` to
   `.env.local`. Make sure that it holds this
   line:

   ```bash
   TADORU_API_URL=http://127.0.0.1:8080
   ```

   Git ignores `.env.local`, so the file stays on your computer.

4. Install the tools and the packages once, in `console/`. mise reads `mise.toml` at the root of
   the repository, so `mise install` works there too:

   ```bash
   mise install
   pnpm install --frozen-lockfile
   ```

5. Start the console, in `console/`:

   ```bash
   pnpm dev
   ```

6. Open the address that `pnpm dev` prints, usually `http://localhost:5173/`.

The dev server sends each request for `/api` to the address in `TADORU_API_URL`. `socat` passes it
on to the socket, so the console and the server meet as they do in a release.

## Who can reach the server through `socat`

`socat` connects to the socket as your user, which is the user of the server. While `socat` runs, each
program on this computer that connects to `127.0.0.1:8080` acts as an operator. It needs no login, as
the command line on the socket needs none. At the end of your work on the console, stop `socat`.

A browser does not get that right. The server takes the word of the socket only for a request with
three properties:

- It has no `Origin` header.
- It has no header whose name starts with `Sec-Fetch-`.
- It has no `Host` header, or its `Host` is `localhost`, `127.0.0.1` or `[::1]`, with or without a port.

A browser adds these headers itself, so the console logs in, and every other page must log in too.
Older builds of the server did not check these headers. In those builds, each page that the browser
opened acted as an operator while `socat` ran.

Each bridge between the browser and the socket must pass `Host` on as the browser sent it. `socat` does.
The dev server of the console does too, because `vite.config.ts` sets `changeOrigin: false` on its
proxy. Do not change that setting. `pnpm serve:csp` passes `Host` on too. A proxy that changes `Host`
to `localhost` or to `127.0.0.1:8080` lets a page that makes its own name resolve to `127.0.0.1` act as
an operator.

## What to expect

- A reload keeps your session, because the console reads it back from the server. A server older
  than `GET /api/session` cannot give it back, and then the console asks you to log in again.
- If the server has no administrator yet, click "Set up Tadoru" on the login page. Read [Setting Up the First Administrator](setup.md).
- If `socat` stops, or the server stops, each read of the console fails with a network error. Start
  them again, then use "Try again" or "Read again".
- Port 8080 must be free. If another program uses it, choose another port in the `socat` command and
  in `TADORU_API_URL`.
