// The panel of a local root on the page of the zone, LocalRootPanel of
// features/zones/local-root/local-root-panel.tsx, as the route /zones/<id>/ draws it. It is
// read-only for every role: where the copy comes from, the serial of the copy of the resolver, the
// withdraw, and the tries of the refresh task. The header keeps the serial of the copy that the
// server holds, so the two serials can differ.
import assert from "node:assert/strict"

import { screen, waitFor } from "@testing-library/react"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import * as session from "@/lib/session/store"

import { english, json } from "../../../helpers.ts"
import { documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

// Each assert compares a text or a count, never an element.

const words = (key: string) => String(english(key))

// 2026-12-18 12:00:00 UTC, in seconds.
const NOON = 1_797_595_200

// The local root as the read of one zone gives it, with the try that failed and a withdraw. The
// server holds the copy 2026121802, and the resolver withdrew 2026121801.
const ROOT = {
  id: "root",
  name: ".",
  kind: "local_root",
  state: "static",
  enabled: true,
  serial: 2026121802,
  records: 22541,
  records_off: 0,
  local_root: {
    in_use: false,
    reason: "withdrawn",
    sources: "listed",
    serial: 2026121801,
    withdrawn: { at: NOON, detail: "com. DS failed from the copy: the signature expired" },
  },
  secondary: {
    primaries: ["192.0.32.132:53", "[2620:0:2d0:202::132]:53"],
    notify_from: null,
    update_forward: null,
    zonemd: "require",
    state: "retrying",
    last_try: { at: NOON + 60, outcome: "failed", transfer: "axfr", detail: "192.0.32.132:53 timed out" },
    running: true,
  },
}

function playServer(zone: object) {
  serve((_, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/root") return json(zone, 200, { etag: '"9.zone"' })
    return undefined
  })
}

// The dd that follows the dt with this label.
function row(label: string) {
  const dd = screen.getByText(words(label)).closest("dt")?.nextElementSibling
  assert.ok(dd, label)
  return dd
}

async function showPanel(zone: object, viewer = false) {
  playServer(zone)
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/root/" })
  if (viewer) session.set({ identity: { id: "2", user: "vic", role: "viewer" }, csrf: "token-2" })
  await documentSettled(queryClient, "loaded")
  await screen.findByRole("heading", { level: 1, name: "." })
}

for (const viewer of [false, true]) {
  test(`${viewer ? "a viewer" : "an admin"} sees the sources, the serial, the withdraw and the tries`, async () => {
    await showPanel(ROOT, viewer)
    await screen.findByText(words("zones.localRoot.sources"))
    assert.equal(row("zones.localRoot.sources").textContent, words("zones.localRoot.sourcesListed"))
    assert.deepEqual(
      [...row("zones.localRoot.addresses").querySelectorAll("li")].map((item) => item.textContent),
      ["192.0.32.132:53", "[2620:0:2d0:202::132]:53"],
    )
    // The header gives the copy that the server holds, and the panel the copy of the resolver.
    assert.equal(
      screen.getByText(words("zones.zoneIntro")).nextElementSibling?.textContent,
      "Local root. Copy withdrawn. Serial 2026121802. 22541 records.",
    )
    const serial = row("zones.localRoot.serial")
    assert.equal(serial.querySelector("span")?.textContent, "2026121801")
    assert.equal(serial.querySelector("p")?.textContent, words("zones.localRoot.serialHelp"))
    const withdrawn = row("zones.localRoot.withdrawnAt")
    assert.equal(withdrawn.querySelector("span")?.textContent, "2026-12-18 12:00:00")
    assert.equal(withdrawn.querySelector("p")?.textContent, "com. DS failed from the copy: the signature expired")
    const tried = row("zones.stub.lastTry")
    assert.ok(tried.textContent?.includes("2026-12-18 12:01:00"))
    assert.ok(tried.textContent?.includes(words("zones.localRoot.tryOf.failed")))
    assert.ok(tried.querySelector(".text-crimson"), "the failed try is crimson")
    assert.equal(tried.querySelector("p")?.textContent, "192.0.32.132:53 timed out")
    assert.equal(row("zones.stub.running").textContent, words("zones.stub.runningNow"))
    // The panel is read-only: the page keeps "Read again" alone.
    const buttons = screen.getAllByRole("button").map((button) => button.textContent)
    assert.deepEqual(buttons, [words("zones.readAgain")])
  })
}

test("a local root that the refresh task does not follow has no tries, and a copy not yet in gives No copy yet", async () => {
  // The read of a local root that waits for the refresh task: no copy, no withdraw and no tries.
  await showPanel({
    ...ROOT,
    serial: undefined,
    records: undefined,
    local_root: { in_use: false, reason: "pending", sources: "built-in" },
    secondary: {
      primaries: ROOT.secondary.primaries,
      notify_from: null,
      update_forward: null,
      zonemd: "require",
      state: "pending",
    },
  })
  await screen.findByText(words("zones.localRoot.sources"))
  assert.equal(row("zones.localRoot.sources").textContent, words("zones.localRoot.sourcesBuiltIn"))
  assert.equal(row("zones.localRoot.serial").querySelector("span")?.textContent, words("zones.localRoot.unloaded"))
  assert.equal(screen.queryAllByText(words("zones.localRoot.withdrawnAt")).length, 0)
  assert.equal(screen.queryAllByText(words("zones.stub.lastTry")).length, 0)
  assert.equal(screen.queryAllByText(words("zones.stub.lastTryNotYet")).length, 0)
  assert.equal(screen.queryAllByText(words("zones.stub.running")).length, 0)
})

test("a read that gives the brief local_root of the list draws no panel, and the page still shows", async () => {
  await showPanel({ ...ROOT, local_root: { in_use: true }, secondary: undefined })
  await screen.findByText(words("zones.localRoot.line"))
  await waitFor(() => assert.equal(screen.queryAllByText(words("zones.localRoot.sources")).length, 0))
  assert.equal(screen.queryAllByText(words("zones.localRoot.serial")).length, 0)
})
