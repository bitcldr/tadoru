// The panel "Expiry times" of the page of one primary zone and its drawer, rendered. The switch
// writes `record_expiry` of zone.toml with PATCH /api/zones/{id}. The server refuses a turn on over
// an expiry time that has passed (expiry-past-on) and a turn off over a zone that still holds one
// (expiry-held). Each refusal shows the words of the console under the switch, with the detail of
// the server, which names the records. Each assert compares a text, never an element.
import assert from "node:assert/strict"

import { act, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import { keys } from "@/lib/api/keys"
import * as session from "@/lib/session/store"

import { english, headersOf, json, problem } from "../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))

const ZONE = {
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "dynamic",
  enabled: true,
  serial: 7,
  served_serial: 7,
  first_serial: 1,
}

// The zone home.arpa. with its switch, and the save of PATCH /api/zones/home, which `saved` can
// answer in place of the server. `recordExpiry` can be a function, so a test changes the zone
// between two reads.
function playServer(
  recordExpiry: boolean | (() => Record<string, unknown>),
  saved: () => Response = () => json({ revision: 8, command: "c-1" }),
) {
  const read = typeof recordExpiry === "boolean" ? () => ({ record_expiry: recordExpiry }) : recordExpiry
  return serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home" && request.method === "GET") {
      return json({ ...ZONE, ...read() }, 200, { etag: '"7.zone"' })
    }
    if (path === "/api/zones/home" && request.method === "PATCH") return saved()
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" }, 200)
    return undefined
  })
}

// The panel "Expiry times", found by its heading.
async function panel(): Promise<HTMLElement> {
  const heading = await screen.findByRole("heading", { name: words("zones.recordExpiry.title") })
  const section = heading.closest("section")
  assert.ok(section !== null)
  return section
}

// The drawer of the zone, open, with its switch moved, and the review saved.
async function moveAndSave(recordExpiry: boolean | (() => Record<string, unknown>), saved?: () => Response) {
  const user = userEvent.setup()
  const { calls } = playServer(recordExpiry, saved)
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  await user.click(within(await panel()).getByRole("button", { name: words("zones.edit.edit") }))
  const drawer = await screen.findByRole("dialog", { name: words("zones.recordExpiry.titleOf", { name: "home.arpa" }) })
  const toggle = within(drawer).getByRole("switch", { name: words("zones.recordExpiry.label") })
  const opened = typeof recordExpiry === "boolean" ? recordExpiry : recordExpiry()["record_expiry"]
  assert.equal(toggle.getAttribute("aria-checked"), String(opened))
  await user.click(toggle)
  await user.click(within(drawer).getByRole("button", { name: words("zones.transfers.review") }))
  await user.click(await within(drawer).findByRole("button", { name: words("settings.save") }))
  return { calls, drawer }
}

test("the panel shows the switch of the zone, on or off, with its line", async () => {
  playServer(true)
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  const shown = await panel()
  assert.equal(within(shown).getAllByText(words("settings.on")).length, 1)
  assert.equal(within(shown).getAllByText(words("zones.recordExpiry.onLine")).length, 1)
})

test("a zone whose read has no record_expiry shows no panel", async () => {
  serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home") return json(ZONE, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" }, 200)
    return undefined
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  await screen.findByRole("heading", { name: words("zones.transfers.title") })
  assert.equal(screen.queryAllByRole("heading", { name: words("zones.recordExpiry.title") }).length, 0)
})

test("a turn on sends record_expiry true with the tag of the read, and closes the drawer", async () => {
  const { calls } = await moveAndSave(false)
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/zones/home").length, 1))
  const [sent] = callsTo(calls, "PATCH", "/api/zones/home")
  assert.deepEqual(JSON.parse(String(sent?.init.body)), { record_expiry: true })
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
})

test("expiry-past-on shows the words of the console under the switch, with the records of the server", async () => {
  const detail =
    "turns the expiry times of zone home on, and the zone holds an expiry time that has passed: test.home.arpa."
  const { drawer } = await moveAndSave(false, () =>
    problem(422, {
      type: "/problems/expiry-past-on",
      title: "The zone holds an expiry time that has passed",
      detail,
      setting: "record_expiry",
    }),
  )
  await within(drawer).findByText(words("zones.recordExpiry.pastOn"))
  assert.equal(within(drawer).getAllByText(detail).length, 1)
  // The form comes back with the switch as the user left it, and the focus on it.
  const toggle = within(drawer).getByRole("switch", { name: words("zones.recordExpiry.label") })
  assert.equal(toggle.getAttribute("aria-checked"), "true")
  // The id of the switch names its hidden input, which gives the focus on to the switch.
  assert.equal(document.activeElement?.getAttribute("role"), "switch")
  // The switch names its help and the refusal, and is invalid.
  assert.equal(
    document.activeElement?.getAttribute("aria-describedby"),
    "record-expiry-switch-help record-expiry-error",
  )
  assert.equal(document.activeElement?.getAttribute("aria-invalid"), "true")
  // The field is invalid, so its label takes the color of the error, and the refusal is one alert.
  assert.equal(toggle.closest('[data-slot="field"]')?.getAttribute("data-invalid"), "true")
  assert.equal(within(drawer).getAllByRole("alert").length, 1)
})

test("expiry-held shows the words of the console under the switch, and they go with the next move", async () => {
  const user = userEvent.setup()
  const detail = "turns the expiry times of zone home off, and the zone still holds an expiry time: test.home.arpa."
  const { drawer } = await moveAndSave(true, () =>
    problem(422, {
      type: "/problems/expiry-held",
      title: "The zone still holds an expiry time",
      detail,
      setting: "record_expiry",
    }),
  )
  await within(drawer).findByText(words("zones.recordExpiry.held"))
  assert.equal(within(drawer).getAllByText(detail).length, 1)
  assert.equal(within(drawer).queryAllByText(words("zones.recordExpiry.pastOn")).length, 0)
  await user.click(within(drawer).getByRole("switch", { name: words("zones.recordExpiry.label") }))
  assert.equal(within(drawer).queryAllByText(words("zones.recordExpiry.held")).length, 0)
})

test("another refusal of the switch shows the words of the server under it", async () => {
  const detail = "turns the expiry times of zone home on, and the clock of this machine is unconfirmed"
  const { drawer } = await moveAndSave(false, () =>
    problem(422, {
      type: "/problems/invalid-configuration",
      title: "The configuration would not be valid",
      detail,
      setting: "record_expiry",
    }),
  )
  await within(drawer).findByText(detail)
  assert.equal(within(drawer).queryAllByText(words("zones.recordExpiry.pastOn")).length, 0)
  assert.equal(within(drawer).queryAllByText(words("zones.recordExpiry.held")).length, 0)
})

test("a viewer sees the panel with no Edit and no line about a thaw", async () => {
  playServer(false)
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  session.set({ identity: { id: "2", user: "vic", role: "viewer" }, csrf: "token-2" })
  await documentSettled(queryClient, "loaded")
  const shown = await panel()
  assert.equal(within(shown).getAllByText(words("settings.off")).length, 1)
  assert.equal(within(shown).queryAllByRole("button", { name: words("zones.edit.edit") }).length, 0)
  assert.equal(within(shown).queryAllByText(words("zones.thawFirst")).length, 0)
})

test("a writer of a frozen zone sees Thaw the zone first in place of Edit", async () => {
  playServer(() => ({ record_expiry: true, state: "frozen" }))
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  const shown = await panel()
  assert.equal(within(shown).getAllByText(words("zones.thawFirst")).length, 1)
  assert.equal(within(shown).queryAllByRole("button", { name: words("zones.edit.edit") }).length, 0)
})

test("a new read moves a switch that the user did not move onto it", async () => {
  const user = userEvent.setup()
  const server = { record_expiry: false }
  playServer(() => ({ ...server }))
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  await user.click(within(await panel()).getByRole("button", { name: words("zones.edit.edit") }))
  const drawer = await screen.findByRole("dialog", { name: words("zones.recordExpiry.titleOf", { name: "home.arpa" }) })
  const toggle = () => within(drawer).getByRole("switch", { name: words("zones.recordExpiry.label") })
  assert.equal(toggle().getAttribute("aria-checked"), "false")
  // Another user turns expiry times on, and the page reads the zone again.
  server.record_expiry = true
  await act(() => queryClient.invalidateQueries({ queryKey: keys.zone("home"), exact: true }))
  await waitFor(() => assert.equal(toggle().getAttribute("aria-checked"), "true"))
})

test("after a 409 the switch that the user moved stays over the new read, with the line of the move", async () => {
  const { calls, drawer } = await moveAndSave(false, () =>
    problem(409, { type: "/problems/stale-revision", title: "The revision moved", current_revision: 9 }),
  )
  await within(drawer).findByText(words("zones.transfers.moved", { revision: "9" }))
  // The page read the zone again after the answer, and the read still says off.
  await waitFor(() => assert.ok(callsTo(calls, "GET", "/api/zones/home").length >= 2))
  const toggle = within(drawer).getByRole("switch", { name: words("zones.recordExpiry.label") })
  assert.equal(toggle.getAttribute("aria-checked"), "true")
})

// A save with an outcome that is not known. `moves` reads the zone again after another change made
// revision 9, and `sends` gives the tag and the key of each send.
async function unknownSave() {
  const user = userEvent.setup()
  const server = { revision: 7, answers: 0 }
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" }, 200)
    if (path !== "/api/zones/home") return undefined
    if (request.method === "GET") {
      return json({ ...ZONE, record_expiry: false }, 200, { etag: `"${server.revision}.zone"` })
    }
    server.answers += 1
    if (server.answers === 1) return problem(409, { type: "/problems/unfinished", title: "Not settled" })
    return json({ revision: 10, command: "c-1" })
  })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  const press = (part: HTMLElement, key: string) => user.click(within(part).getByRole("button", { name: words(key) }))
  const open = async () => {
    await press(await panel(), "zones.edit.edit")
    return screen.findByRole("dialog", { name: words("zones.recordExpiry.titleOf", { name: "home.arpa" }) })
  }
  const turnOn = async (drawer: HTMLElement) => {
    await user.click(within(drawer).getByRole("switch", { name: words("zones.recordExpiry.label") }))
    await press(drawer, "zones.transfers.review")
    await press(drawer, "settings.save")
  }
  const drawer = await open()
  await turnOn(drawer)
  await within(drawer).findByText(words("zones.edit.unknown"))
  await waitFor(() => assert.equal(queryClient.isFetching(), 0))
  return {
    drawer,
    open,
    turnOn,
    press,
    moves: async () => {
      server.revision = 9
      await act(() => queryClient.invalidateQueries({ queryKey: keys.zone("home"), exact: true }))
    },
    close: async () => {
      // The form holds a change, so the first Escape arms "Discard changes".
      await user.keyboard("{Escape}{Escape}")
      await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
    },
    sends: async (count: number) => {
      await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/zones/home").length, count))
      return callsTo(calls, "PATCH", "/api/zones/home").map((call) => ({
        tag: headersOf(call).get("if-match"),
        key: headersOf(call).get("idempotency-key"),
      }))
    },
  }
}

test("a repeated save after an unknown outcome goes with the tag and the key of its first try", async () => {
  const { drawer, moves, press, sends } = await unknownSave()
  await moves()
  await press(drawer, "settings.save")
  const [first, second] = await sends(2)
  assert.equal(first?.tag, '"7.zone"')
  assert.deepEqual(second, first)
})

test("a form that opens again over the same read sends a new request with the tag of that read", async () => {
  const { close, open, turnOn, sends } = await unknownSave()
  await close()
  await turnOn(await open())
  const [first, second] = await sends(2)
  assert.equal(second?.tag, first?.tag)
  assert.notEqual(second?.key, first?.key)
})

test("a form that opens again over a later read sends a new save", async () => {
  const { close, moves, open, turnOn, sends } = await unknownSave()
  await close()
  await moves()
  await turnOn(await open())
  const [first, second] = await sends(2)
  assert.equal(second?.tag, '"9.zone"')
  assert.notEqual(second?.key, first?.key)
})

test("a form that opens again before the later read comes sends a new save too", async () => {
  const { close, moves, open, turnOn, sends } = await unknownSave()
  await close()
  const drawer = await open()
  await moves()
  await turnOn(drawer)
  const [first, second] = await sends(2)
  assert.equal(second?.tag, '"9.zone"')
  assert.notEqual(second?.key, first?.key)
})
