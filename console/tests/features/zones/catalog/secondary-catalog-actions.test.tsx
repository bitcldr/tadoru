// The actions of a secondary catalog on its page, features/zones/zone-page.tsx, and in the list,
// features/zones/page.tsx: "Turn off", "Turn on", "Remove zone" and "Release change", with the
// words of each question, the request and what follows each answer. Each assert compares a text, a
// count or a boolean.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Zones } from "@/features/zones/page"
import { ZonePage } from "@/features/zones/zone-page"
import i18n from "@/i18n"

import { headersOf, json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

const NAME = "catalog.partner.example"
const TAG = '"3.zone"'
const words = (key: string, values: Record<string, unknown> = {}) => i18n.t(key, values)
const member = (name: string) => ({
  zone: name,
  name: `${name}.partner.example.`,
  label: name,
  groups: [],
  profile: null,
  leaving_to: null,
})
const plan = (digest: string, removes: number) => ({
  reason: "removals",
  serial: 9,
  digest,
  adds: 0,
  removes,
  changes: 1,
  members: 5,
})

function catalogZone(catalog: object = {}, parts: object = {}) {
  return {
    id: "cat",
    name: `${NAME}.`,
    kind: "secondary_catalog",
    enabled: true,
    state: "static",
    serial: 4,
    records: 6,
    replication: { transfer: { allow: [] }, notify: null, notify_key: null, primary_key: null },
    catalog: {
      member_names: ["partner.example."],
      max_members: 50,
      member: {},
      group: [],
      state: "valid",
      members: [member("a"), member("b")],
      refused: [],
      held: null,
      ...catalog,
    },
    ...parts,
  }
}

const held = (digest: string, removes: number) => catalogZone({ state: "held", held: plan(digest, removes) })

// `now` is the zone that each read gives, which a test changes where the server would.
async function openPage(first: object, answer: (method: string, path: string) => Response | undefined) {
  const server = { now: first }
  const { calls } = serve((request, path) => {
    const played = answer(request.method, path)
    if (played !== undefined) return played
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones") return json([server.now])
    if (path === "/api/zones/cat") return json(server.now, 200, { etag: TAG })
    if (path === "/api/zones/cat/records") return json({ records: [], version: "v1", zone: "cat" })
    return undefined
  })
  const user = userEvent.setup()
  const { queryClient, router } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/cat/" })
  await documentSettled(queryClient, "loaded")
  await screen.findByRole("heading", { name: new RegExp(`^${words("zones.catalog.members")} `) })
  const choose = async (item: string) => {
    await user.click(await screen.findByRole("button", { name: words("zones.rowActions", { name: NAME }) }))
    await user.click(await screen.findByRole("menuitem", { name: words(item) }))
  }
  return { user, calls, choose, server, router }
}

const question = () => screen.findByRole("alertdialog")
const questions = () => screen.queryAllByRole("alertdialog").length
const says = (element: HTMLElement, text: string) => element.textContent?.includes(text) === true
const landed = () => json({ command: "a", revision: 9, warnings: [] })

test("Turn off says that the members stay, and sends the turn with the tag of the read", async () => {
  const { user, calls, choose } = await openPage(catalogZone(), (method) => (method === "PATCH" ? landed() : undefined))
  await choose("zones.turnOff")
  const asked = await question()
  assert.equal(says(asked, words("zones.turnOffTitle", { name: NAME })), true)
  assert.equal(says(asked, words("zones.made.turnOffDescription", { name: NAME })), true)
  assert.equal(callsTo(calls, "PATCH", "/api/zones/cat").length, 0)
  await user.click(within(asked).getByRole("button", { name: words("zones.turnOff") }))
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/zones/cat").length, 1))
  const [sent] = callsTo(calls, "PATCH", "/api/zones/cat")
  assert.deepEqual(JSON.parse(String(sent?.init.body)), { enabled: false })
  assert.equal(headersOf(sent).get("if-match"), TAG)
  await screen.findByText(words("zones.turnedOff", { name: NAME }))
})

test("a turn off takes the change that waits off the page, though the read still holds it", async () => {
  const page = await openPage(held("d1", 4), (method) => {
    if (method !== "PATCH") return undefined
    page.server.now = catalogZone({ state: "held", held: plan("d1", 4) }, { enabled: false, serving: "off" })
    return landed()
  })
  assert.equal(screen.queryAllByRole("button", { name: words("zones.made.release") }).length, 1)
  await page.choose("zones.turnOff")
  await page.user.click(within(await question()).getByRole("button", { name: words("zones.turnOff") }))
  await screen.findByText(words("zones.made.stateOf.off"))
  assert.equal(screen.queryAllByRole("button", { name: words("zones.made.release") }).length, 0)
})

test("a catalog that is off turns on with one click", async () => {
  const off = catalogZone({ state: "off" }, { enabled: false, serving: "off" })
  const { calls, choose } = await openPage(off, (method) => (method === "PATCH" ? landed() : undefined))
  await choose("zones.turnOn")
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/zones/cat").length, 1))
  assert.deepEqual(JSON.parse(String(callsTo(calls, "PATCH", "/api/zones/cat")[0]?.init.body)), { enabled: true })
  assert.equal(questions(), 0)
})

test("Remove zone counts the members that go with the catalog, and sends the removal", async () => {
  const { user, calls, choose } = await openPage(catalogZone(), (method) =>
    method === "DELETE" ? landed() : undefined,
  )
  await choose("zones.remove")
  const asked = await question()
  assert.equal(says(asked, words("zones.made.removeDescription", { name: NAME, count: 2 })), true)
  assert.equal(says(asked, "the 2 zones that it made"), true)
  await user.click(within(asked).getByRole("button", { name: words("zones.remove") }))
  await waitFor(() => assert.equal(callsTo(calls, "DELETE", "/api/zones/cat").length, 1))
  assert.equal(headersOf(callsTo(calls, "DELETE", "/api/zones/cat")[0]).get("if-match"), TAG)
})

for (const [members, key] of [
  [[member("a")], "zones.made.removeDescription"],
  [[], "zones.made.removeDescriptionNone"],
] as const) {
  test(`Remove zone from the list asks with the ${members.length} members of its own read`, async () => {
    const zone = catalogZone({ members })
    const { calls } = serve((request, path) => {
      if (path === "/api/zones") return json([{ ...zone, catalog: undefined }])
      if (path === "/api/zones/cat") return request.method === "DELETE" ? landed() : json(zone, 200, { etag: TAG })
      return undefined
    })
    const user = userEvent.setup()
    renderPage(Zones, { route: "zones", at: "/zones/" })
    await user.click(await screen.findByRole("button", { name: words("zones.rowActions", { name: NAME }) }))
    await user.click(await screen.findByRole("menuitem", { name: words("zones.remove") }))
    const asked = await question()
    assert.equal(says(asked, words(key, { name: NAME, count: members.length })), true)
    assert.equal(says(asked, "{{"), false)
    await user.click(within(asked).getByRole("button", { name: words("zones.remove") }))
    await waitFor(() => assert.equal(callsTo(calls, "DELETE", "/api/zones/cat").length, 1))
  })
}

const RELEASE = "/api/zones/cat/catalog/release"
const counts = (removes: number) => words("zones.made.releaseDescription", { adds: 0, removes, changes: 1, members: 5 })
const digests = (calls: Parameters<typeof callsTo>[0]) =>
  callsTo(calls, "POST", RELEASE).map((call) => (JSON.parse(String(call.init.body)) as { digest: string }).digest)

async function openRelease(first: object, answer: () => Response) {
  const page = await openPage(first, (method, path) => (method === "POST" && path === RELEASE ? answer() : undefined))
  await page.user.click(screen.getByRole("button", { name: words("zones.made.release") }))
  const asked = await question()
  const send = () => page.user.click(within(asked).getByRole("button", { name: words("zones.made.release") }))
  return { ...page, asked, send }
}

test("Release change asks with the counts, sends the digest, and shows what the sync did", async () => {
  const page = await openRelease(held("d1", 4), () => {
    page.server.now = catalogZone()
    return json({ last_sync: { at: 1, outcome: "applied", revision: 12, added: 0, removed: 4, changed: 1 } })
  })
  assert.equal(says(page.asked, words("zones.made.releaseTitle", { name: NAME })), true)
  assert.equal(says(page.asked, counts(4)), true)
  assert.equal(says(page.asked, "stops answering for each zone that it removes"), true)
  assert.deepEqual(digests(page.calls), [])
  await page.send()
  await screen.findByText(words("zones.made.released", { name: NAME, added: 0, removed: 4, changed: 1 }))
  assert.deepEqual(digests(page.calls), ["d1"])
  await waitFor(() => assert.equal(questions(), 0))
  // The button went with the change, so the focus is on the heading of the panel.
  assert.equal(screen.queryAllByRole("button", { name: words("zones.made.release") }).length, 0)
  await waitFor(() => assert.equal(document.activeElement?.textContent, `${words("zones.catalog.members")} 2`))
})

test("Cancel of the question sends nothing, and the focus goes back to the button", async () => {
  const { user, asked, calls } = await openRelease(held("d1", 4), () => json({}))
  await user.click(within(asked).getByRole("button", { name: words("feedback.cancel") }))
  await waitFor(() => assert.equal(questions(), 0))
  assert.deepEqual(digests(calls), [])
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("zones.made.release")))
})

const moved = (held: object | null) =>
  problem(409, { type: "/problems/catalog-moved", title: "Moved", detail: "x", setting: "digest", held })

test("a plan that moved shows its new counts in the question, and only the next click releases it", async () => {
  const page = await openRelease(held("d1", 4), () => {
    page.server.now = held("d2", 5)
    return moved(plan("d2", 5))
  })
  await page.send()
  await within(page.asked).findByText(words("zones.made.releaseMoved"))
  assert.equal(says(page.asked, counts(5)), true)
  assert.equal(says(page.asked, counts(4)), false)
  assert.deepEqual(digests(page.calls), ["d1"])
  await page.send()
  await waitFor(() => assert.deepEqual(digests(page.calls), ["d1", "d2"]))
})

test("a plan that moved to nothing closes the question and says so", async () => {
  const page = await openRelease(held("d1", 4), () => {
    page.server.now = catalogZone()
    return moved(null)
  })
  await page.send()
  await screen.findByText(words("zones.made.releaseNotHeld", { name: NAME }))
  await waitFor(() => assert.equal(questions(), 0))
})

test("a plan that moved shows the counts of the answer where the read of the zone fails", async () => {
  let sent = false
  const page = await openPage(held("d1", 4), (method, path) => {
    if (method === "POST" && path === RELEASE) {
      sent = true
      return moved(plan("d2", 5))
    }
    return sent && path === "/api/zones/cat" ? problem(503, { type: "/problems/x", title: "No read" }) : undefined
  })
  await page.user.click(screen.getByRole("button", { name: words("zones.made.release") }))
  const asked = await question()
  const send = () => page.user.click(within(asked).getByRole("button", { name: words("zones.made.release") }))
  await send()
  await within(asked).findByText(words("zones.made.releaseMoved"))
  assert.equal(says(asked, counts(5)), true)
  await send()
  await waitFor(() => assert.deepEqual(digests(page.calls), ["d1", "d2"]))
})

test("a read behind the question changes neither its counts nor the digest that it sends", async () => {
  const page = await openRelease(held("d1", 4), () =>
    problem(503, { type: "/problems/catalog-release-unknown", title: "Not known", detail: "read the zone" }),
  )
  page.server.now = held("d2", 5)
  await page.send()
  await within(page.asked).findByText(words("zones.made.releaseUnknown"))
  assert.equal(says(page.asked, "read the zone"), true)
  assert.equal(says(page.asked, counts(4)), true)
  await page.send()
  await waitFor(() => assert.deepEqual(digests(page.calls), ["d1", "d1"]))
})

test("a refusal shows the words of the server, and the question stays", async () => {
  const { asked, send } = await openRelease(held("d1", 4), () =>
    problem(409, { type: "/problems/catalog-paced", title: "The catalog zone waits for its bound", detail: "later" }),
  )
  await send()
  await within(asked).findByText("The catalog zone waits for its bound")
  assert.equal(says(asked, "later"), true)
  assert.equal(questions(), 1)
})
