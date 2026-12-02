import assert from "node:assert/strict"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { createServer, type IncomingHttpHeaders, request, type Server } from "node:http"
import type { AddressInfo } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { after, test } from "node:test"

import { apiBase, fileFor, handler, pathOf, policy, upstreamPath } from "../../scripts/serve-csp.ts"

const PAGES = fileURLToPath(new URL("../fixtures/pages", import.meta.url))
const TEMP = mkdtempSync(join(tmpdir(), "tadoru-serve-csp-"))
after(() => rmSync(TEMP, { recursive: true, force: true }))

const INDEX = { status: 200, file: join(PAGES, "index.html") }
const MISSING = { status: 404, file: join(PAGES, "404.html") }

test("fileFor gives a file of the build as it is", () => {
  assert.deepEqual(fileFor("/", PAGES), INDEX)
  assert.deepEqual(fileFor("/index.html", PAGES), INDEX)
  assert.deepEqual(fileFor("/assets/index-a1b2.js", PAGES), { status: 200, file: join(PAGES, "assets/index-a1b2.js") })
})

test("fileFor gives index.html with 200 for each route, as the server does", () => {
  for (const path of ["/zones/a/", "/zones/a", "/settings/dns/", "/assets", "/assets/", "/x.js/", "/a.b/c/"]) {
    assert.deepEqual(fileFor(path, PAGES), INDEX, path)
  }
})

test("fileFor gives 404.html with 404 for a path with a dot in its last part and no file", () => {
  for (const path of ["/x.js", "/nothing.txt", "/zones/a/b.css", "/assets/index-a1b2.js.map"]) {
    assert.deepEqual(fileFor(path, PAGES), MISSING, path)
  }
})

test("fileFor matches the case of each letter, also on a disk that does not", () => {
  assert.deepEqual(fileFor("/INDEX.HTML", PAGES), MISSING)
  assert.deepEqual(fileFor("/Assets/index-a1b2.js", PAGES), MISSING)
})

test("fileFor refuses what the server refuses", () => {
  for (const path of [
    "/../package.json",
    "/%2e%2e/package.json",
    "/a/./b",
    "/a//b",
    "/a%2Fb",
    "/%E0%A4%A",
    "/a%5Cb",
    "/a%25b",
    "/a%3Fb",
    "/a%00b",
  ]) {
    assert.equal(fileFor(path, PAGES), null, path)
  }
})

test("policy adds the hashes of csp-hashes.json to script-src and style-src", () => {
  writeFileSync(
    join(TEMP, "csp-hashes.json"),
    JSON.stringify({ "script-src": ["'sha256-a'"], "style-src": ["'sha256-b'"] }),
  )
  assert.equal(
    policy(TEMP),
    "default-src 'self'; script-src 'self' 'sha256-a'; style-src 'self' 'sha256-b'; " +
      "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  )
})

test("policy fails when csp-hashes.json is missing", () => {
  assert.throws(() => policy(join(TEMP, "missing")), /ENOENT/)
})

test("pathOf gives the path of a request target", () => {
  assert.equal(pathOf("/zones/a/?a=1"), "/zones/a/")
  assert.equal(pathOf(undefined), "/")
})

test("pathOf gives the raw path, with no normalization, and null for a target with no path", () => {
  assert.equal(pathOf("/a/../b?x#y"), "/a/../b")
  assert.equal(pathOf("/a/%2e/b#y"), "/a/%2e/b")
  assert.equal(pathOf("http://host/x/../api?y=1"), "/x/../api")
  assert.equal(pathOf("http://host?y=1"), "/")
  assert.equal(pathOf("*"), null)
})

test("apiBase reads TADORU_API_URL, and gives null when it is not set or empty", () => {
  assert.equal(apiBase({ TADORU_API_URL: "http://127.0.0.1:8081" })?.href, "http://127.0.0.1:8081/")
  assert.equal(apiBase({}), null)
  assert.equal(apiBase({ TADORU_API_URL: "" }), null)
})

test("apiBase fails for an address that is not an http URL", () => {
  assert.throws(() => apiBase({ TADORU_API_URL: "not a url" }), /TADORU_API_URL/)
  assert.throws(() => apiBase({ TADORU_API_URL: "unix:/run/api.sock" }), /TADORU_API_URL/)
})

type Answer = { status: number; headers: IncomingHttpHeaders; body: string }

// Starts a server on a free port of 127.0.0.1, and closes it after the test.
async function listen(server: Server): Promise<string> {
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done))
  after(() => server.close())
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

// Sends one request with node:http, and reads the whole answer.
function send(url: string, method = "GET", body?: string, headers: Record<string, string> = {}): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const outgoing = request(url, { method, headers }, (incoming) => {
      let text = ""
      incoming.setEncoding("utf8")
      incoming.on("data", (chunk: string) => (text += chunk))
      incoming.on("end", () => resolve({ status: incoming.statusCode ?? 0, headers: incoming.headers, body: text }))
      // An answer that the server cuts before its end.
      incoming.on("close", () => {
        if (!incoming.complete) reject(new Error("the answer was cut"))
      })
    })
    outgoing.on("error", reject)
    outgoing.end(body)
  })
}

// A fake Tadoru: it answers 201 with two cookies and the request it saw.
async function fakeApi(): Promise<string> {
  const server = createServer((incoming, outgoing) => {
    let text = ""
    incoming.setEncoding("utf8")
    incoming.on("data", (chunk: string) => (text += chunk))
    incoming.on("end", () => {
      outgoing.writeHead(201, {
        "content-type": "application/json",
        "set-cookie": ["tadoru_session=abc; Path=/api; HttpOnly", "other=1; Path=/api"],
      })
      outgoing.end(
        JSON.stringify({
          method: incoming.method,
          url: incoming.url,
          body: text,
          csrf: incoming.headers["x-csrf-token"],
          cookie: incoming.headers.cookie,
          host: incoming.headers.host,
        }),
      )
    })
  })
  return listen(server)
}

test("handler forwards /api to TADORU_API_URL, with the body, and keeps set-cookie", async () => {
  const api = await fakeApi()
  const base = await listen(createServer(handler(PAGES, "default-src 'self'", new URL(api))))
  const answer = await send(`${base}/api/session?a=1`, "POST", '{"user":"ada"}', {
    "content-type": "application/json",
    "x-csrf-token": "token-1",
    cookie: "tadoru_session=abc",
  })
  assert.equal(answer.status, 201)
  assert.deepEqual(answer.headers["set-cookie"], ["tadoru_session=abc; Path=/api; HttpOnly", "other=1; Path=/api"])
  assert.deepEqual(JSON.parse(answer.body), {
    method: "POST",
    url: "/api/session?a=1",
    body: '{"user":"ada"}',
    csrf: "token-1",
    cookie: "tadoru_session=abc",
    host: new URL(base).host,
  })
})

// The server takes the word of its socket only for a Host of the loopback. A
// Host of 127.0.0.1 in place of the name of the page hides a page that makes
// its own name resolve to 127.0.0.1, so the Host of the browser goes on as it
// is.
test("handler forwards /api with the Host that the browser sent", async () => {
  const api = await fakeApi()
  const base = await listen(createServer(handler(PAGES, "default-src 'self'", new URL(api))))
  const answer = await send(`${base}/api/server`, "GET", undefined, { host: "evil.example:8080" })
  assert.equal(answer.status, 201)
  assert.equal((JSON.parse(answer.body) as { host: string }).host, "evil.example:8080")
})

test("handler sets the policy on a forwarded answer too", async () => {
  const api = await fakeApi()
  const base = await listen(createServer(handler(PAGES, "default-src 'self'", new URL(api))))
  const answer = await send(`${base}/api/health`)
  assert.equal(answer.headers["content-security-policy"], "default-src 'self'")
})

test("handler forwards /api itself, and not a path that only starts with /api", async () => {
  const api = await fakeApi()
  const base = await listen(createServer(handler(PAGES, "default-src 'self'", new URL(api))))
  const exact = await send(`${base}/api`)
  assert.equal(exact.status, 201)
  assert.equal((JSON.parse(exact.body) as { url: string }).url, "/api")
  const other = await send(`${base}/apix`)
  assert.equal(other.status, 200)
  assert.match(other.body, /<div id="root">/)
})

test("handler forwards to the path of TADORU_API_URL", async () => {
  const api = await fakeApi()
  const base = await listen(createServer(handler(PAGES, "default-src 'self'", new URL(`${api}/prefix/`))))
  const answer = await send(`${base}/api/health?a=1`)
  assert.equal((JSON.parse(answer.body) as { url: string }).url, "/prefix/api/health?a=1")
})

// A server that takes the connection and closes it at once, with no answer.
// Unlike a closed port, no other process can take it during the test.
async function silentApi(): Promise<string> {
  const server = createServer()
  server.on("connection", (socket) => socket.destroy())
  return listen(server)
}

test("handler answers 502 when the server at TADORU_API_URL does not answer", async () => {
  const api = await silentApi()
  const base = await listen(createServer(handler(PAGES, "default-src 'self'", new URL(api))))
  const answer = await send(`${base}/api/health`)
  assert.equal(answer.status, 502)
})

test("handler cuts the answer when the server fails after its headers", async () => {
  const half = createServer((_incoming, outgoing) => {
    outgoing.writeHead(200, { "content-type": "text/plain" })
    outgoing.write("part")
    setTimeout(() => outgoing.socket?.destroy(), 20)
  })
  const api = await listen(half)
  const base = await listen(createServer(handler(PAGES, "default-src 'self'", new URL(api))))
  await assert.rejects(send(`${base}/api/health`), /the answer was cut/)
})

test("upstreamPath joins the path of the API and the path and query of the request", () => {
  assert.equal(upstreamPath(new URL("http://h:1"), "/api/session?a=1"), "/api/session?a=1")
  assert.equal(upstreamPath(new URL("http://h:1/prefix"), "/api/session?a=1"), "/prefix/api/session?a=1")
  assert.equal(upstreamPath(new URL("http://h:1/prefix/"), "/api"), "/prefix/api")
})

// A request target in absolute form names a host. Only its path and query go
// on, so the request still goes to TADORU_API_URL in origin form.
test("upstreamPath keeps only the path and query of an absolute target", () => {
  assert.equal(upstreamPath(new URL("http://h:1"), "http://evil.example/api/x?y=1"), "/api/x?y=1")
})

test("handler answers 404 for /api when TADORU_API_URL is not set, and still serves pages", async () => {
  const base = await listen(createServer(handler(PAGES, "default-src 'self'", null)))
  const api = await send(`${base}/api/health`)
  assert.equal(api.status, 404)
  const page = await send(`${base}/zones/a/`)
  assert.equal(page.status, 200)
  assert.equal(page.headers["content-security-policy"], "default-src 'self'")
  assert.match(page.body, /<div id="root">/)
})

test("handler answers a missing file with 404.html, and a refused path with 400", async () => {
  const base = await listen(createServer(handler(PAGES, "default-src 'self'", null)))
  const missing = await send(`${base}/x.js`)
  assert.equal(missing.status, 404)
  assert.match(missing.body, /<title>404.html<\/title>/)
  assert.equal((await send(`${base}/x.js/`)).status, 200)
  assert.equal((await send(`${base}/a//b`)).status, 400)
})

// Sends a request with the path as it is. A URL string would let node:http
// remove each ".." and "." before the request goes out.
function sendRaw(base: string, path: string): Promise<number> {
  const { hostname, port } = new URL(base)
  return new Promise((resolve, reject) => {
    const outgoing = request({ hostname, port, path }, (incoming) => {
      incoming.resume()
      incoming.on("end", () => resolve(incoming.statusCode ?? 0))
    })
    outgoing.on("error", reject)
    outgoing.end()
  })
}

test("handler reads the raw path, as the server does, and does not forward a path outside /api", async () => {
  const api = await fakeApi()
  const base = await listen(createServer(handler(PAGES, "default-src 'self'", new URL(api))))
  for (const path of ["/a/../b", "/a/%2e/b", "/a\\b", "/x/../api/health"]) {
    assert.equal(await sendRaw(base, path), 400, path)
  }
  assert.equal(await sendRaw(base, "/api/health"), 201)
})
