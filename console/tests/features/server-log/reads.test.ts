// The reads of the server log on the cache of queries.
import assert from "node:assert/strict"
import { test } from "node:test"

import { QueryObserver } from "@tanstack/query-core"

import type { LogPage } from "../../../features/server-log/lines.ts"
import {
  emptyText,
  isLogsBusy,
  isLogsUnavailable,
  leaveNewest,
  pageKey,
  pageQuery,
  pollServerLog,
  readNewest,
  restartServerLog,
  shownProblem,
} from "../../../features/server-log/reads.ts"
import type { LogLine } from "../../../lib/api/logs.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import type { ServerLogFilters } from "../../../lib/polling/server-log-filters.ts"
import { json, problem } from "../../helpers.ts"

const NOW = 1_760_000_000_000
const ALL: ServerLogFilters = { level: "info", range: "all", size: 200 }

function line(seq: number): LogLine {
  return { seq, at_ms: NOW - seq, level: "info", target: "tadoru", line: `line ${seq}` }
}

// An answer of the server: its lines and its cursors.
const page =
  (parts: { older?: string; newer?: string; reset?: boolean; more_newer?: boolean }, ...lines: LogLine[]) =>
  () =>
    json({
      lines,
      more_newer: false,
      reset: false,
      gap: 0,
      lost: 0,
      stopped: false,
      oldest_at_ms: NOW - 1000,
      ...parts,
    })

// A server that answers each call with the next answer of its list, and keeps the method, the
// path and the query of each call. An answer can wait for a promise of the test.
function server(...answers: (() => Response | Promise<Response>)[]) {
  const urls: string[] = []
  const send = async (input: RequestInfo | URL) => {
    const request = input as Request
    const url = new URL(request.url)
    urls.push(`${request.method} ${url.pathname}${url.search}`)
    return (answers.shift() ?? page({ newer: "e-1" }))()
  }
  return { urls, send: send as typeof fetch }
}

const pause = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))

// Waits until the check holds, and fails the test after the deadline. So a slow machine gives a
// test more time, and no test waits for ever.
async function until(check: () => boolean, deadline = 3000): Promise<void> {
  const end = Date.now() + deadline
  while (!check()) {
    if (Date.now() > end) assert.fail("the check did not hold before the deadline")
    await pause(10)
  }
}

// An answer that waits until the test gives it.
function heldAnswer() {
  let give: (response: Response) => void = () => undefined
  const held = new Promise<Response>((resolve) => (give = resolve))
  return { held: () => held, give }
}
const signal = () => new AbortController().signal
const DOWN = { newest: true, atTop: false }
const OLDER = { newest: false, atTop: true }

function watch(send: typeof fetch, client = makeQueryClient(), before: string | null = null) {
  const observer = new QueryObserver(client, pageQuery(ALL, before, send))
  const stop = observer.subscribe(() => undefined)
  const data = () => client.getQueryData<LogPage>(pageKey(ALL, before))
  return { client, observer, stop, data }
}

test("the key of a page holds the level, the range, the size and the cursor", () => {
  assert.deepEqual(pageQuery(ALL, null).queryKey, ["logs", { level: "info", range: "all", size: 200, before: null }])
  assert.deepEqual(pageQuery({ level: "warn", range: "1h", size: 100 }, "e-5").queryKey, [
    "logs",
    { level: "warn", range: "1h", size: 100, before: "e-5" },
  ])
})

const logsBusy = () => problem(429, { type: "/problems/logs-busy", title: "Two reads of the log run already" })
// The 429 of the guard of the credentials, which another read of the log does not cause.
const guardBusy = () => problem(429, { type: "/problems/too-many-in-flight", title: "Too many attempts at once" })

// The server asks for one second in Retry-After, so the second read waits for it.
test("the first logs-busy reads once more after one second", async () => {
  const { urls, send } = server(logsBusy, page({ newer: "e-1" }, line(1)))
  const { observer, stop } = watch(send)
  await pause(500)
  assert.equal(urls.length, 1)
  await until(() => observer.getCurrentResult().data !== undefined)
  assert.equal(urls.length, 2)
  assert.deepEqual(observer.getCurrentResult().data?.lines, [line(1)])
  stop()
})

test("a second logs-busy gives the problem", async () => {
  const { urls, send } = server(logsBusy, logsBusy)
  const { observer, stop } = watch(send)
  await pause(500)
  assert.equal(urls.length, 1)
  await until(() => observer.getCurrentResult().error !== null)
  assert.equal(urls.length, 2)
  assert.equal(observer.getCurrentResult().error?.type, "/problems/logs-busy")
  stop()
})

test("a 429 of the guard gives the problem at once, with no second read", async () => {
  const { urls, send } = server(guardBusy)
  const { observer, stop } = watch(send)
  await until(() => observer.getCurrentResult().error !== null)
  // A retry would come one second later, so the test waits past it.
  await pause(1200)
  assert.equal(urls.length, 1)
  assert.equal(observer.getCurrentResult().error?.type, "/problems/too-many-in-flight")
  stop()
})

test("isLogsBusy is true for the 429 of a third read of the log only", () => {
  assert.equal(isLogsBusy({ type: "/problems/logs-busy", title: "", status: 429 }), true)
  assert.equal(isLogsBusy({ type: "/problems/too-many-in-flight", title: "", status: 429 }), false)
  assert.equal(isLogsBusy({ type: "/problems/logs-unavailable", title: "", status: 503 }), false)
})

test("isLogsUnavailable is true for the 503 of a server with no ring only", () => {
  assert.equal(isLogsUnavailable({ type: "/problems/logs-unavailable", title: "", status: 503 }), true)
  assert.equal(isLogsUnavailable({ type: "/problems/accounts-busy", title: "", status: 503 }), false)
  assert.equal(isLogsUnavailable({ type: "/problems/logs-busy", title: "", status: 429 }), false)
})

test("a count away from the top counts the new lines, and the lines of the page do not move", async () => {
  const { urls, send } = server(page({ newer: "e-2" }, line(2), line(1)), page({ newer: "e-4" }, line(3), line(4)))
  const { client, stop, data } = watch(send)
  await until(() => data() !== undefined)
  assert.equal(await pollServerLog(client, ALL, DOWN, signal(), send), null)
  assert.deepEqual(data()?.lines, [line(2), line(1)])
  assert.deepEqual(data()?.fresh, { after: "e-4", count: 2, full: false, more: false })
  assert.deepEqual(urls, ["GET /api/logs?level=info&limit=200", "GET /api/logs?level=info&after=e-2&limit=200"])
  stop()
})

test("a reset on a count gives restarted, and changes no count", async () => {
  const { send } = server(page({ newer: "e-2" }, line(2)), page({ newer: "f-1", reset: true }, line(1)))
  const { client, stop, data } = watch(send)
  await until(() => data() !== undefined)
  assert.equal(await pollServerLog(client, ALL, OLDER, signal(), send), "restarted")
  assert.equal(data()?.fresh.count, 0)
  stop()
})

test("a failed count gives its problem, and a stopped count gives nothing", async () => {
  const gone = () => problem(503, { type: "/problems/logs-unavailable", title: "The recent lines cannot be read here" })
  const { send } = server(page({ newer: "e-2" }, line(2)), gone, page({ newer: "e-5" }, line(3), line(4)))
  const { client, stop, data } = watch(send)
  await until(() => data() !== undefined)
  const failed = await pollServerLog(client, ALL, DOWN, signal(), send)
  assert.equal(typeof failed === "object" && failed?.type, "/problems/logs-unavailable")
  // The stub answers the stopped count with two lines, and the poll drops them.
  const stopped = new AbortController()
  stopped.abort()
  assert.equal(await pollServerLog(client, ALL, DOWN, stopped.signal, send), null)
  assert.deepEqual(data()?.fresh, { after: "e-2", count: 0, full: false, more: false })
  stop()
})

// A page with a cursor whose answer has reset holds the newest lines of a new run. The restart
// removes the pages with a cursor with no read, and the newest page reads again. The older page
// stays watched while the walk restarts, as in the panel before its next render.
test("a restart removes the pages with a cursor with no read, and reads the newest page again", async () => {
  const { urls, send } = server(
    page({ older: "e-1", newer: "e-2" }, line(2)),
    page({ newer: "f-3", reset: true }, line(3)),
    page({ newer: "f-3" }, line(3)),
  )
  const newest = watch(send)
  const { client, data } = newest
  await until(() => data() !== undefined)
  const older = watch(send, client, "e-1")
  await until(() => older.data() !== undefined)
  assert.equal(older.data()?.reset, true)
  await restartServerLog(client, ALL)
  await until(() => urls.length === 3 && data()?.lines[0]?.seq === 3)
  assert.equal(client.getQueryData(pageKey(ALL, "e-1")), undefined)
  older.stop()
  assert.deepEqual(data()?.lines, [line(3)])
  assert.deepEqual(urls, [
    "GET /api/logs?level=info&limit=200",
    "GET /api/logs?level=info&before=e-1&limit=200",
    "GET /api/logs?level=info&limit=200",
  ])
  newest.stop()
})

// "Older" from the newest page while a poll reads it again: the read stops, so the newest page
// keeps the copy whose older the walk took, and no line falls between the two pages.
test("leaving the newest page stops its read, and the page keeps the older of the walk", async () => {
  const late = heldAnswer()
  const { send } = server(page({ older: "e-1", newer: "e-2" }, line(2)), late.held)
  const { client, stop, data } = watch(send)
  await until(() => data() !== undefined)
  const reading = readNewest(client, ALL)
  await pause()
  await leaveNewest(client, ALL)
  late.give(
    json({
      lines: [line(9)],
      older: "e-9",
      newer: "e-9",
      more_newer: false,
      reset: false,
      gap: 0,
      lost: 0,
      stopped: false,
    }),
  )
  await reading
  await pause()
  assert.equal(data()?.older, "e-1")
  assert.deepEqual(data()?.lines, [line(2)])
  stop()
})

// The words of the page in place of the words of the server, by a fake t that names its key.
const t = (key: string) => `<${key}>`

test("the page gives its own words to logs-busy and to logs-unavailable, and no other problem", () => {
  const busy = {
    type: "/problems/logs-busy",
    title: "Two reads of the log run already",
    status: 429,
    detail: "two reads",
  }
  assert.deepEqual(shownProblem(busy, t), { ...busy, title: "<serverLog.busy>", detail: undefined })
  const gone = {
    type: "/problems/logs-unavailable",
    title: "No ring",
    status: 503,
    detail: "this server keeps no ring",
  }
  assert.deepEqual(shownProblem(gone, t), {
    ...gone,
    title: "<serverLog.unavailable>",
    detail: "this server keeps no ring",
  })
  const bare = { type: "/problems/logs-unavailable", title: "No ring", status: 503 }
  assert.deepEqual(shownProblem(bare, t), { ...bare, title: "<serverLog.unavailable>", detail: "No ring" })
  const guard = { type: "/problems/too-many-in-flight", title: "Too many attempts at once", status: 429 }
  assert.equal(shownProblem(guard, t), guard)
  const accounts = { type: "/problems/accounts-busy", title: "The accounts did not answer", status: 503 }
  assert.equal(shownProblem(accounts, t), accounts)
})

test("an empty newest page offers a quieter level, except under Trace", () => {
  for (const level of ["error", "warn", "info", "debug"] as const) {
    assert.deepEqual(emptyText(level), { title: "serverLog.empty", description: "serverLog.emptyQuieter" }, level)
  }
  assert.deepEqual(emptyText("trace"), { title: "serverLog.empty", description: null })
})

test("an empty newest page under a text or a source names the filter that no line matches", () => {
  const cases = [
    [{ text: true, source: false }, "serverLog.emptyByText"],
    [{ text: false, source: true }, "serverLog.emptyBySource"],
    [{ text: true, source: true }, "serverLog.emptyByBoth"],
  ] as const
  for (const [filtered, title] of cases) {
    for (const level of ["error", "warn", "info", "debug"] as const) {
      assert.deepEqual(emptyText(level, filtered), { title, description: "serverLog.emptyOtherQuieter" }, level)
    }
    assert.deepEqual(emptyText("trace", filtered), { title, description: "serverLog.emptyOther" })
  }
  assert.deepEqual(emptyText("info", { text: false, source: false }), {
    title: "serverLog.empty",
    description: "serverLog.emptyQuieter",
  })
})

test("the key of a page holds the text and the source, so each filter has its own pages", () => {
  assert.deepEqual(pageQuery({ ...ALL, text: "refused", source: "tadoru" }, null).queryKey, [
    "logs",
    { level: "info", range: "all", size: 200, text: "refused", source: "tadoru", before: null },
  ])
})

// Each new read of the newest page, the poll at the top and "Back to newest", says whether its
// newest line comes from a new run of the server: a seq below the one that the page held. A
// higher seq is the same run.
test("a new read of the newest page with a lower seq is a new run, for the poll and for Back to newest", async () => {
  const TOP = { newest: true, atTop: true }
  for (const read of ["poll", "newest"] as const) {
    const { send } = server(page({ newer: "e-900" }, line(900)), page({ newer: "f-12" }, line(12)))
    const { client, stop, data } = watch(send)
    await until(() => data() !== undefined)
    const outcome =
      read === "poll" ? await pollServerLog(client, ALL, TOP, signal(), send) : await readNewest(client, ALL)
    assert.equal(outcome, read === "poll" ? "newRun" : true, read)
    assert.deepEqual(data()?.lines, [line(12)], read)
    stop()
  }
})

test("a new read of the newest page with a higher seq is the same run", async () => {
  const TOP = { newest: true, atTop: true }
  for (const read of ["poll", "newest"] as const) {
    const { send } = server(page({ newer: "e-900" }, line(900)), page({ newer: "e-901" }, line(901), line(900)))
    const { client, stop, data } = watch(send)
    await until(() => data() !== undefined)
    const outcome =
      read === "poll" ? await pollServerLog(client, ALL, TOP, signal(), send) : await readNewest(client, ALL)
    assert.equal(outcome, read === "poll" ? null : false, read)
    assert.equal(data()?.lines[0]?.seq, 901, read)
    stop()
  }
})
