// A save of "Transfers and NOTIFY" whose reply is lost, while another admin takes a rule out: no later
// save writes the rule back but by choice, over a review that names it. The server of the test holds
// the rules and refuses a tag that is not the one in force. Each assert compares a text or a number,
// never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"

import { english, headersOf, json, problem } from "../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))

type Rule = { from: string[] }
const OFFICE: Rule = { from: ["192.0.2.53"] }
const REVOKED: Rule = { from: ["198.51.100.7"] }
const NOTIFY = "203.0.113.9"

const tagOf = (revision: number) => `"${revision}.${"0".repeat(32)}"`

const NO_RIGHT = "your role cannot change a zone"

// The server of the zone home.arpa. `lose` drops the next reply, `limit` and `forbid` refuse each save, `noCheck`
// fails each check, and `held` keeps each read waiting.
async function page() {
  const zone = { revision: 7, allow: [OFFICE, REVOKED], notify: [NOTIFY] as string[] | null }
  const net = {
    lose: false,
    limit: false,
    forbid: false,
    noCheck: false,
    lost: "",
    held: null as PromiseWithResolvers<void> | null,
  }
  const read = () =>
    json(
      {
        id: "home",
        name: "home.arpa.",
        kind: "primary",
        state: "dynamic",
        enabled: true,
        replication: {
          transfer: { allow: zone.allow.map((rule) => ({ ...rule, encrypted: false })) },
          notify: zone.notify,
        },
      },
      200,
      { etag: tagOf(zone.revision) },
    )
  const stale = () =>
    problem(409, { type: "/problems/stale-revision", title: "Stale", current_revision: zone.revision })
  const unfinished = () => problem(409, { type: "/problems/unfinished", title: "Not settled" })
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === "/api/server") return json({ zones: {} }, 200, { etag: '"7.server"' })
    const current = request.headers.get("if-match") === tagOf(zone.revision)
    if (path === "/api/zones/home/check") {
      if (net.noCheck) return problem(500, { type: "/problems/internal", title: "Failed" })
      // The server answers a check as the save of its key.
      if (request.headers.get("idempotency-key") === net.lost) return unfinished()
      const answer = { results_owed: false, revision: zone.revision, unchanged: false, waits_for_restart: [] }
      return current ? json({ ...answer, warnings: [] }) : stale()
    }
    if (path !== "/api/zones/home") return undefined
    if (request.method === "GET") return net.held === null ? read() : net.held.promise.then(read)
    return patched(request, current)
  })
  async function patched(request: Request, current: boolean): Promise<Response> {
    if (net.lose) {
      net.lose = false
      net.lost = request.headers.get("idempotency-key") ?? ""
      return unfinished()
    }
    if (net.forbid) return problem(403, { type: "/problems/forbidden", title: "Forbidden", detail: NO_RIGHT })
    if (net.limit) return problem(429, { type: "/problems/rate-limited", title: "Too many requests" })
    if (!current) return stale()
    const body = (await request.clone().json()) as { "transfer.allow"?: Rule[] }
    zone.allow = body["transfer.allow"] ?? zone.allow
    zone.revision += 1
    return json({ command: "api:9", revision: zone.revision, warnings: [] })
  }
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  const user = userEvent.setup()
  const sent = (method: string, path: string) =>
    callsTo(calls, method, path).map((call) => ({
      tag: headersOf(call).get("if-match"),
      key: headersOf(call).get("idempotency-key"),
    }))
  const press = (key: string) =>
    user.click(within(screen.getByRole("dialog")).getByRole("button", { name: words(key) }))
  return {
    zone,
    net,
    user,
    press,
    refresh: () => queryClient.invalidateQueries(),
    settled: () => waitFor(() => assert.equal(queryClient.isFetching(), 0)),
    open: async () => {
      const [edit] = await screen.findAllByRole("button", { name: words("zones.edit.edit") })
      assert.ok(edit !== undefined)
      await user.click(edit)
      return screen.findByRole("dialog")
    },
    // Adds one network to the first rule.
    edit: async (drawer: HTMLElement) => {
      const [networks] = within(drawer).getAllByRole("textbox", { name: words("zones.transfers.networks") })
      assert.ok(networks !== undefined)
      await user.type(networks, "{Enter}192.0.2.54")
    },
    close: async () => {
      await user.keyboard("{Escape}{Escape}")
      await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
    },
    saves: () => sent("PATCH", "/api/zones/home"),
    checks: () => sent("POST", "/api/zones/home/check"),
    // Another admin takes the second rule out.
    revoke: () => {
      zone.allow = [OFFICE]
      zone.revision += 1
    },
  }
}

const PASSES = words("settings.check.accepted_one")
const has = (allow: readonly Rule[], rule: Rule) => allow.some((one) => one.from.includes(rule.from[0] ?? ""))

test("a form that opens again before the read of a revoked rule keeps the older tag, and the rule stays gone", async () => {
  const shown = await page()
  const drawer = await shown.open()
  await shown.edit(drawer)
  await shown.press("zones.transfers.review")
  await within(drawer).findByText(PASSES)
  shown.net.lose = true
  shown.net.held = Promise.withResolvers<void>()
  await shown.press("settings.save")
  await within(drawer).findByText(words("zones.edit.unknown"))
  await shown.close()
  const again = await shown.open()
  await shown.edit(again)
  // The read of now comes with the rule gone, under the draft that still holds it.
  shown.revoke()
  shown.net.held.resolve()
  await shown.settled()
  await shown.press("zones.transfers.review")
  // The check sends the request of the save, so the 409 comes before the save.
  await within(again).findByText(words("zones.transfers.moved", { revision: "8" }))
  assert.equal(within(again).queryAllByRole("button", { name: words("settings.save") }).length, 0)
  assert.equal(has(shown.zone.allow, REVOKED), false)
  assert.equal(shown.saves().length, 1)

  // The second save is a choice: its review has the line, and names the rule as added.
  await shown.press("zones.transfers.review")
  await within(again).findByText(PASSES)
  assert.equal(within(again).getAllByText(words("zones.transfers.moved", { revision: "8" })).length, 1)
  const added = within(again).getByText(words("zones.listAdded")).nextElementSibling
  assert.equal(added?.textContent?.includes("198.51.100.7"), true)
  await shown.press("settings.save")
  await waitFor(() => assert.equal(shown.saves().length, 2))
  const [first, second] = shown.saves()
  assert.equal(second?.tag, tagOf(8))
  assert.notEqual(second?.key, first?.key)
  await waitFor(() => assert.equal(has(shown.zone.allow, REVOKED), true))
})

test("a second change after the one that the 409 named needs its own 409", async () => {
  const shown = await page()
  const drawer = await shown.open()
  await shown.edit(drawer)
  shown.revoke()
  await shown.press("zones.transfers.review")
  await within(drawer).findByText(words("zones.transfers.moved", { revision: "8" }))
  await shown.settled()
  // Another admin changes the rules once more, and the page reads it with no word to the user.
  shown.zone.allow = [{ from: ["192.0.2.60"] }]
  shown.zone.revision += 1
  await shown.press("zones.transfers.review")
  await within(drawer).findByText(words("zones.transfers.moved", { revision: "9" }))
  assert.equal(shown.saves().length, 0)
})

test("after an unknown outcome, a full quota leaves it unknown, and the next save repeats the first", async () => {
  const shown = await page()
  const drawer = await shown.open()
  await shown.edit(drawer)
  await shown.press("zones.transfers.review")
  await within(drawer).findByText(PASSES)
  shown.net.lose = true
  await shown.press("settings.save")
  await within(drawer).findByText(words("zones.edit.unknown"))
  shown.net.limit = true
  await shown.press("settings.save")
  await waitFor(() => assert.equal(shown.saves().length, 2))
  await shown.settled()
  assert.equal(within(drawer).getAllByText(words("zones.edit.unknown")).length, 1)
  shown.net.limit = false
  await shown.press("settings.save")
  await waitFor(() => assert.equal(shown.saves().length, 3))
  assert.equal(new Set(shown.saves().map(({ key, tag }) => `${key} ${tag}`)).size, 1)
})

test("a save after a failed check goes with the tag of the draft, and not with that of the newer read", async () => {
  const shown = await page()
  const drawer = await shown.open()
  await shown.edit(drawer)
  shown.revoke()
  shown.net.noCheck = true
  await shown.refresh()
  await shown.press("zones.transfers.review")
  await shown.press("settings.save")
  await within(drawer).findByText(words("zones.transfers.moved", { revision: "8" }))
  assert.equal(
    shown
      .saves()
      .map(({ tag }) => tag)
      .join(),
    tagOf(7),
  )
  assert.equal(has(shown.zone.allow, REVOKED), false)
})

test("after an unknown outcome, the check over a newer read sends the request of the save", async () => {
  const shown = await page()
  const drawer = await shown.open()
  await shown.edit(drawer)
  await shown.press("zones.transfers.review")
  await within(drawer).findByText(PASSES)
  shown.net.lose = true
  // A change of something else, which the page reads right after the save.
  shown.zone.revision += 1
  await shown.press("settings.save")
  await waitFor(() => assert.equal(shown.checks().length, 3))
  const requests = [...shown.saves(), ...shown.checks()].map(({ key, tag }) => `${key} ${tag}`)
  assert.equal(new Set(requests).size, 1, requests.join("\n"))
})

test("after a lost reply, a refusal of the right shows beside the unknown outcome, and the key stays", async () => {
  const shown = await page()
  const drawer = await shown.open()
  await shown.edit(drawer)
  await shown.press("zones.transfers.review")
  await within(drawer).findByText(PASSES)
  shown.net.lose = true
  await shown.press("settings.save")
  await within(drawer).findByText(words("zones.edit.unknown"))
  shown.net.forbid = true
  for (const count of [2, 3]) {
    await shown.press("settings.save")
    await waitFor(() => assert.equal(shown.saves().length, count))
    await within(drawer).findByText(NO_RIGHT)
    assert.equal(within(drawer).getAllByText(words("zones.edit.unknown")).length, 1)
  }
  assert.equal(new Set(shown.saves().map(({ key }) => key)).size, 1)
})
