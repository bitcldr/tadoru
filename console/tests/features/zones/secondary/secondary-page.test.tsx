// The panel of a secondary zone on the page of the zone, SecondaryPanel of
// features/zones/secondary/panel.tsx, as the route /zones/<id>/ draws it: its primaries, where
// its copy stands, the copy with its deadline, the timers and the tries. An operator and an admin
// see "Refresh now" at its end, and a viewer sees the rows alone.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import * as session from "@/lib/session/store"

import { english, headersOf, json } from "../../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

// Each assert compares a text, a count or a boolean, never an element. A failed assert prints
// its values, and an element of the page is too large to print.

const words = (key: string) => String(english(key))
// A word with its values, as the page fills them.
const filled = (key: string, values: Record<string, string | number>) =>
  Object.entries(values).reduce((text, [name, value]) => text.replace(`{{${name}}}`, String(value)), words(key))

// 2026-12-23 14:44:17 UTC, in seconds.
const AT = 1_798_037_057
// 2100-01-01 00:00:00 UTC, in seconds: a next check that stays ahead of the clock of the test,
// because the page takes the time of its read from the clock.
const AHEAD = 4_102_444_800

// A secondary zone with its first copy, as the read of one zone of a scratch server gave it.
const COPIED = {
  id: "sec",
  name: "sec.test.",
  kind: "secondary",
  enabled: true,
  state: "static",
  serial: 1,
  records: 3,
  records_off: 0,
  secondary: {
    primaries: ["127.0.0.1:5380"],
    primary_pins: null,
    primary_client_certificate: false,
    notify_from: null,
    update_forward: null,
    zonemd: null,
    state: "fresh",
    copy: { serial: 1, from: "127.0.0.1:5380", transferred: AT, checked: AT, expires: AT + 1_209_600 },
    timers: { refresh: 3600, retry: 900, expire: 1_209_600 },
    next_check_at: AHEAD,
    last_try: { at: AT, outcome: "loaded", transfer: "axfr", detail: "127.0.0.1:5380 gave serial 1 by AXFR" },
    running: false,
    verification: { at: AT, serial: 1, outcome: "absent", dnssec: false, detail: "the apex holds no ZONEMD record" },
  },
  replication: { transfer: null, notify: null, notify_key: null, primary_key: null },
  served_serial: 1,
  first_serial: 1,
}

// A secondary zone while a try runs, with a check after its transfer and the minute of an ask
// ahead. The server gives no next check while a try runs.
const RUNNING = {
  ...COPIED,
  secondary: {
    ...COPIED.secondary,
    copy: { ...COPIED.secondary.copy, checked: AT + 120 },
    next_check_at: undefined,
    running: true,
    next_refresh_at: AHEAD,
  },
}

// A secondary zone whose copy expired: it keeps its serial and its times, with no deadline, and
// answers no name. The server then gives no count of records.
const EXPIRED = {
  ...COPIED,
  records: undefined,
  records_off: undefined,
  serving: "expired",
  reason: "the copy of the secondary zone expired",
  secondary: {
    ...COPIED.secondary,
    state: "expired",
    copy: { serial: 1, from: "127.0.0.1:5380", transferred: AT, checked: AT },
    last_try: { at: AT, outcome: "failed", transfer: "none", detail: "127.0.0.1:5380 gave no answer" },
  },
}

// A secondary zone that is off. The refresh task does not follow it, so the read gives no state,
// no try, no next check and no minute, and keeps the deadline of the copy.
const OFF = {
  ...COPIED,
  enabled: false,
  serving: "off",
  reason: "zone.toml turns the zone off",
  secondary: {
    primaries: COPIED.secondary.primaries,
    primary_pins: null,
    primary_client_certificate: false,
    notify_from: null,
    update_forward: null,
    zonemd: null,
    copy: COPIED.secondary.copy,
    timers: COPIED.secondary.timers,
  },
}

// A secondary zone whose tries failed, with no copy yet.
const FAILED = {
  ...COPIED,
  serial: undefined,
  records: undefined,
  records_off: undefined,
  serving: "unloaded",
  reason: "the secondary zone holds no copy yet",
  secondary: {
    ...COPIED.secondary,
    state: "unloaded",
    copy: undefined,
    timers: undefined,
    next_check_at: undefined,
    last_try: { at: AT, outcome: "failed", transfer: "axfr", detail: "127.0.0.1:5399 refused the connection" },
  },
}

// Each GET of the zone takes the next read of `zones`, and keeps the last one. The records follow
// the serial of the read that the page holds. GET /api/server gives `zonemd` of [zones], or none.
function play(
  zones: readonly object[],
  refresh?: (request: Request) => Response,
  records?: (serial: number) => string[],
  zonemd?: string,
) {
  let reads = 0
  let serial = 0
  return serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/sec") {
      const zone = zones[Math.min(reads, zones.length - 1)] as { serial?: number }
      reads += 1
      serial = zone.serial ?? 0
      return json(zone, 200, { etag: `"${reads}.zone"` })
    }
    if (path === "/api/zones/sec/records") {
      const lines = (records?.(serial) ?? []).map((record) => ({ record, off: false }))
      return json({ records: lines, version: `v${serial}`, zone: "sec" })
    }
    if (path === "/api/zones/sec/refresh" && request.method === "POST" && refresh) return refresh(request)
    if (path === "/api/server") {
      return json({ zones: { transfer: { allow: [] }, notify: [], ...(zonemd ? { zonemd } : {}) } }, 200, {
        etag: '"7.server"',
      })
    }
    return undefined
  })
}

// The dd that follows the dt with this label.
function row(label: string): Element {
  const dd = screen.getByText(words(label)).closest("dt")?.nextElementSibling
  if (dd === undefined || dd === null) throw new Error(`no row ${label}`)
  return dd
}

const shown = (text: string) => screen.queryByText(text) !== null
const pageHolds = (text: string) => document.body.textContent?.includes(text) === true

async function showPage(
  zone: object | readonly object[],
  {
    viewer = false,
    refresh,
    records,
    zonemd,
  }: {
    viewer?: boolean
    refresh?: (request: Request) => Response
    records?: (serial: number) => string[]
    zonemd?: string
  } = {},
) {
  const served = play(Array.isArray(zone) ? zone : [zone], refresh, records, zonemd)
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/sec/" })
  if (viewer) session.set({ identity: { id: "2", user: "vic", role: "viewer" }, csrf: "token-2" })
  await documentSettled(queryClient, "loaded")
  await screen.findByRole("heading", { level: 1, name: "sec.test" })
  await screen.findByText(words("zones.secondary.primaries"))
  return served
}

const refreshButton = () => screen.queryByRole("button", { name: words("zones.stub.refreshNow.action") })
const hasRefresh = () => refreshButton() !== null
const hasWhole = () => screen.queryByRole("button", { name: words("zones.secondary.wholeNow.action") }) !== null
const hasTransfersPanel = () => screen.queryByRole("heading", { name: words("zones.transfers.title") }) !== null

async function clickRefresh(user: ReturnType<typeof userEvent.setup>) {
  const button = refreshButton()
  if (button === null) throw new Error("no Refresh now")
  await user.click(button)
}

test("an admin sees the copy, its deadline, its timers, the last try and Refresh now", async () => {
  await showPage(COPIED)
  assert.equal(row("zones.secondary.primaries").textContent, "127.0.0.1:5380")
  assert.equal(row("zones.stub.state").textContent, words("zones.secondary.stateOf.fresh"))
  assert.equal(row("zones.secondary.serial").textContent, "1")
  assert.equal(row("zones.secondary.from").textContent, "127.0.0.1:5380")
  assert.equal(row("zones.secondary.transferred").textContent, "2026-12-23 14:44:17")
  assert.equal(row("zones.secondary.expires").textContent, `2027-01-06 14:44:17${words("zones.secondary.expiresHelp")}`)
  assert.equal(row("zones.stub.timers").textContent?.includes("14 days"), true)
  assert.equal(row("zones.secondary.nextCheck").textContent, "2100-01-01 00:00:00")
  assert.equal(row("zones.stub.lastTry").textContent?.includes(words("zones.secondary.tryOf.loaded")), true)
  assert.equal(row("zones.stub.lastTry").textContent?.includes("127.0.0.1:5380 gave serial 1 by AXFR"), true)
  assert.equal(shown(words("zones.stub.running")), false)
  assert.equal(shown(words("zones.stub.refreshFrom")), false)
  assert.equal(hasRefresh(), true)
})

test("a try that runs shows the check after the transfer, the try and the minute of an ask", async () => {
  await showPage(RUNNING)
  assert.equal(row("zones.secondary.checked").textContent, `2026-12-23 14:46:17${words("zones.secondary.checkedHelp")}`)
  assert.equal(row("zones.stub.running").textContent, words("zones.stub.runningNow"))
  assert.equal(
    row("zones.stub.refreshFrom").textContent,
    `2100-01-01 00:00:00${words("zones.secondary.refreshFromHelp")}`,
  )
  assert.equal(shown(words("zones.secondary.nextCheck")), false)
})

test("a next check whose time passed says that it waits for a free place", async () => {
  await showPage({ ...COPIED, secondary: { ...COPIED.secondary, next_check_at: AT } })
  assert.equal(
    row("zones.secondary.nextCheck").textContent,
    `2026-12-23 14:44:17${words("zones.secondary.nextCheckPassed")}`,
  )
})

test("a viewer sees the rows and no Refresh now", async () => {
  await showPage(COPIED, { viewer: true })
  assert.equal(row("zones.secondary.serial").textContent, "1")
  assert.equal(hasRefresh(), false)
  assert.equal(hasWhole(), false)
})

test("a zone with no copy says so, has no copy rows, and shows the try that failed", async () => {
  await showPage(FAILED)
  assert.equal(row("zones.secondary.serial").textContent, words("zones.secondary.noCopy"))
  assert.equal(row("zones.stub.state").textContent, words("zones.secondary.stateOf.unloaded"))
  for (const label of ["from", "transferred", "checked", "expires", "nextCheck"]) {
    assert.equal(shown(words(`zones.secondary.${label}`)), false, label)
  }
  assert.equal(shown(words("zones.stub.timers")), false)
  assert.equal(row("zones.stub.lastTry").textContent?.includes(words("zones.secondary.tryOf.failed")), true)
  assert.equal(row("zones.stub.lastTry").textContent?.includes("127.0.0.1:5399 refused the connection"), true)
})

test("an expired copy keeps its serial and its times, has no deadline, and shows its state in red", async () => {
  await showPage(EXPIRED)
  assert.equal(row("zones.stub.state").textContent, words("zones.secondary.stateOf.expired"))
  assert.equal(row("zones.stub.state").querySelector(".text-crimson") !== null, true)
  assert.equal(row("zones.secondary.serial").textContent, "1")
  assert.equal(row("zones.secondary.from").textContent, "127.0.0.1:5380")
  assert.equal(shown(words("zones.secondary.expires")), false)
  assert.equal(hasRefresh(), true)
})

test("a zone that is off shows its copy with no state, no deadline, no tries and no Refresh now", async () => {
  await showPage(OFF)
  assert.equal(row("zones.secondary.serial").textContent, "1")
  assert.equal(row("zones.secondary.from").textContent, "127.0.0.1:5380")
  for (const label of ["zones.stub.state", "zones.secondary.expires", "zones.secondary.nextCheck"]) {
    assert.equal(shown(words(label)), false, label)
  }
  assert.equal(shown(words("zones.stub.lastTry")), false)
  assert.equal(hasRefresh(), false)
})

test("a secondary catalog shows the panel of its copy too", async () => {
  // The catalog object of a secondary catalog, as a scratch server gave it.
  const catalog = { member_names: ["."], max_members: 50, member: {}, group: [], state: "fresh", members: [] }
  await showPage({ ...COPIED, kind: "secondary_catalog", catalog: { ...catalog, refused: [], held: null } })
  assert.equal(row("zones.secondary.serial").textContent, "1")
  assert.equal(hasRefresh(), true)
})

test("Refresh now asks with no key, shows the line of a secondary zone, and reads the zone again", async () => {
  const user = userEvent.setup()
  const { calls } = await showPage(COPIED, {
    refresh: () => json({ zone: "sec", started: false, running: false, queued: false }, 202),
  })
  await clickRefresh(user)
  await screen.findByText(words("zones.secondary.refreshNow.floorSoon"))
  const [ask] = callsTo(calls, "POST", "/api/zones/sec/refresh")
  assert.equal(headersOf(ask).get("idempotency-key"), null)
  assert.equal(headersOf(ask).get("if-match"), null)
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/zones/sec").length, 2))
  assert.equal(shown(words("zones.secondary.refreshNow.floorSoon")), true)
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  await waitFor(() => assert.equal(shown(words("zones.secondary.refreshNow.floorSoon")), false))
})

test("a read after Refresh now that holds a new copy reads the records again, with no Read again", async () => {
  const user = userEvent.setup()
  const second = {
    ...COPIED,
    serial: 2,
    secondary: { ...COPIED.secondary, copy: { ...COPIED.secondary.copy, serial: 2 } },
  }
  const { calls } = await showPage([COPIED, second], {
    refresh: () => json({ zone: "sec", started: false, running: false, queued: false }, 202),
    records: (serial) => [`sec.test. 300 IN A 192.0.2.${serial}`],
  })
  await waitFor(() => assert.equal(pageHolds("192.0.2.1"), true))
  await clickRefresh(user)
  await waitFor(() => assert.equal(row("zones.secondary.serial").textContent, "2"))
  await waitFor(() => assert.equal(pageHolds("192.0.2.2"), true))
  assert.equal(pageHolds("192.0.2.1"), false)
  assert.equal(callsTo(calls, "GET", "/api/zones/sec/records").length, 2)
})

test("a refusal of no refresh task shows its line in crimson words of a secondary zone", async () => {
  const user = userEvent.setup()
  await showPage(COPIED, {
    refresh: () =>
      json({ type: "/problems/refresh-not-running", title: "No refresh task", status: 503 }, 503, {
        "content-type": "application/problem+json",
      }),
  })
  await clickRefresh(user)
  const line = await screen.findByText(words("zones.secondary.refreshNow.notRunning"))
  assert.equal(line.className.includes("text-crimson"), true)
})

test("Transfer the whole zone asks first, then sends the body of a whole transfer and shows its line", async () => {
  const user = userEvent.setup()
  const bodies: string[] = []
  const { calls } = await showPage(COPIED, {
    refresh: (request) => {
      void request
        .clone()
        .text()
        .then((body) => bodies.push(body))
      return json({ zone: "sec", started: true, running: true, queued: false, next_refresh_at: AHEAD }, 202)
    },
  })
  await user.click(screen.getByRole("button", { name: words("zones.secondary.wholeNow.action") }))
  const question = await screen.findByRole("alertdialog")
  const asked = filled("zones.secondary.wholeNow.question", { name: "sec.test" })
  assert.equal(question.textContent?.includes(asked), true)
  assert.equal(callsTo(calls, "POST", "/api/zones/sec/refresh").length, 0)
  await user.click(within(question).getByRole("button", { name: words("zones.secondary.wholeNow.action") }))
  await screen.findByText(words("zones.secondary.wholeNow.started"))
  const [ask] = callsTo(calls, "POST", "/api/zones/sec/refresh")
  assert.equal(headersOf(ask).get("idempotency-key"), null)
  assert.equal(headersOf(ask).get("if-match"), null)
  await waitFor(() => assert.equal(bodies.join(), '{"full":true}'))
})

test("a Cancel of the question of a whole transfer sends nothing", async () => {
  const user = userEvent.setup()
  const { calls } = await showPage(COPIED, {
    refresh: () => json({ zone: "sec", started: true, running: true, queued: false }, 202),
  })
  await user.click(screen.getByRole("button", { name: words("zones.secondary.wholeNow.action") }))
  const question = await screen.findByRole("alertdialog")
  await user.click(within(question).getByRole("button", { name: words("feedback.cancel") }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  assert.equal(callsTo(calls, "POST", "/api/zones/sec/refresh").length, 0)
  assert.equal(shown(words("zones.secondary.wholeNow.started")), false)
})

test("a try that runs answers a whole transfer with the line that it did not start", async () => {
  const user = userEvent.setup()
  await showPage(COPIED, { refresh: () => json({ zone: "sec", started: false, running: true, queued: false }, 202) })
  await user.click(screen.getByRole("button", { name: words("zones.secondary.wholeNow.action") }))
  const question = await screen.findByRole("alertdialog")
  await user.click(within(question).getByRole("button", { name: words("zones.secondary.wholeNow.action") }))
  await screen.findByText(words("zones.secondary.wholeNow.running"))
})

test("the ZONEMD check shows its outcome, its copy and the setting of the DNS settings in force", async () => {
  // The zone names its own rules, so the transfers panel reads no DNS settings, and the page reads
  // them for the setting of ZONEMD alone.
  const replication = { transfer: { allow: [] }, notify: [], notify_key: null, primary_key: null }
  await showPage({ ...COPIED, replication }, { zonemd: "require" })
  const text = () => row("zones.secondary.zonemd.label").textContent ?? ""
  assert.equal(text().includes(words("zones.secondary.zonemd.outcome.absent")), true)
  const of = filled("zones.secondary.zonemd.of", { serial: 1, time: "2026-12-23 14:44:17" })
  assert.equal(text().includes(of), true)
  assert.equal(text().includes("the apex holds no ZONEMD record"), true)
  const setting = filled("zones.secondary.zonemd.inDns", { policy: words("zones.secondary.zonemd.policy.require") })
  await waitFor(() => assert.equal(text().includes(setting), true))
})

test("a copy that its parent zone does not prove says why it is refused and what to do", async () => {
  const detail = "the DS set of the parent of the zone is not known: DNSSEC validation is off"
  const verification = { at: AT, serial: 2, outcome: "refused", reason: "parent-unknown", dnssec: false, detail }
  await showPage({ ...COPIED, secondary: { ...COPIED.secondary, zonemd: "require", verification } })
  const text = row("zones.secondary.zonemd.label").textContent ?? ""
  assert.equal(text.includes(words("zones.secondary.zonemd.refused.parent-unknown")), true)
  assert.equal(text.includes(detail), true)
  assert.equal(text.includes(words("zones.secondary.zonemd.todo.parent-unknown")), true)
})

test("a zone whose zone.toml turns ZONEMD off says that no copy is checked", async () => {
  const off = { ...COPIED, secondary: { ...COPIED.secondary, zonemd: "off", verification: undefined } }
  await showPage(off)
  const text = row("zones.secondary.zonemd.label").textContent ?? ""
  assert.equal(text.includes(words("zones.secondary.zonemd.off")), true)
  const setting = filled("zones.secondary.zonemd.inFile", { policy: words("zones.secondary.zonemd.policy.off") })
  assert.equal(text.includes(setting), true)
})

test("a secondary zone has the panel Transfers and NOTIFY with Edit", async () => {
  await showPage(COPIED)
  await screen.findByRole("heading", { name: words("zones.transfers.title") })
  assert.equal(screen.queryAllByRole("button", { name: words("zones.edit.edit") }).length > 0, true)
})

test("a member of a secondary catalog has no panel Transfers and NOTIFY", async () => {
  await showPage({ ...COPIED, made_by: "cat", member: { label: "m1", groups: [], profile: null, set_here: [] } })
  assert.equal(row("zones.secondary.serial").textContent, "1")
  assert.equal(hasTransfersPanel(), false)
})

test("a secondary catalog has the panel Transfers and NOTIFY and Transfer the whole zone", async () => {
  const catalog = { member_names: ["."], max_members: 50, member: {}, group: [], state: "fresh", members: [] }
  await showPage({ ...COPIED, kind: "secondary_catalog", catalog: { ...catalog, refused: [], held: null } })
  await screen.findByRole("heading", { name: words("zones.transfers.title") })
  assert.equal(hasWhole(), true)
})

test("the transfers panel of a secondary catalog with no query_from says that it answers this host alone", async () => {
  const catalog = { member_names: ["."], max_members: 50, member: {}, group: [], state: "fresh", members: [] }
  await showPage({ ...COPIED, kind: "secondary_catalog", catalog: { ...catalog, refused: [], held: null } })
  await screen.findByRole("heading", { name: words("zones.transfers.title") })
  assert.equal(pageHolds(words("zones.catalog.queryFrom")), true)
  // The DNS settings hold no rule, and the zone takes them, so no secondary can read it.
  await waitFor(() => assert.equal(pageHolds(words("zones.catalog.noRule")), true))
})

test("the transfers panel of a secondary zone shows no line of a catalog", async () => {
  await showPage(COPIED)
  await screen.findByRole("heading", { name: words("zones.transfers.title") })
  assert.equal(pageHolds(words("zones.catalog.queryFrom")), false)
})
