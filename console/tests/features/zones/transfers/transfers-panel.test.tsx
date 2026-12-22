// The panel "Transfers and NOTIFY" of the page of one zone and its drawer, rendered, for the rules
// that name TSIG keys and pins of client certificates, and that ask for TLS or QUIC. A rule names
// its networks, its keys, its pins, or more than one. GET /api/zones/{id} leaves `from` out where
// a rule names no network, and GET /api/server gives it as null. The panel and the review show
// each condition. The drawer edits the keys and the pins of a rule as it edits its networks, and a
// save sends no `from` for a rule of keys alone or of pins alone, because the server refuses an
// empty one with 422. Each assert compares a text, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"

import { english, json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

// The English text of a key, with its values and without the tags of the mono face.
const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values)
    .reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))
    .replaceAll(/<\/?(networks|keys|pins)>/g, "")

// A pin of a client certificate: the SHA-256 of its public key, in base64.
const PIN = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="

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

// The zone home.arpa. with its replication, the DNS settings with their rules, and the save of
// PATCH /api/zones/home, which `saved` can answer in place of the server.
function playServer(
  replication: unknown,
  dnsRules: unknown = [],
  saved: () => Response = () => json({ revision: 8, command: "c-1" }),
) {
  return serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home" && request.method === "GET") {
      return json({ ...ZONE, replication }, 200, { etag: '"7.zone"' })
    }
    if (path === "/api/zones/home" && request.method === "PATCH") return saved()
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" }, 200)
    if (path === "/api/server") {
      return json({ zones: { transfer: { allow: dnsRules }, notify: [] } }, 200, { etag: '"7.server"' })
    }
    return undefined
  })
}

// The text of the line that holds a mono part of the panel or of the drawer.
async function lineOf(text: string): Promise<string> {
  const part = (await screen.findAllByText(text))[0]
  assert.ok(part !== undefined)
  assert.ok(part.classList.contains("font-mono"), text)
  return String(part.parentElement?.textContent)
}

test("the panel shows a rule of the zone with a key alone, and a rule with networks and keys", async () => {
  const replication = {
    transfer: { allow: [{ key: ["xfr.example"] }, { from: ["192.0.2.53"], key: ["a.example", "b.example"] }] },
    notify: [],
  }
  playServer(replication)
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  await screen.findByRole("heading", { name: words("zones.transfers.title") })
  assert.equal(await lineOf("xfr.example"), words("settings.table.ruleKey_one", { keys: "xfr.example" }))
  assert.equal(
    await lineOf("a.example, b.example"),
    words("settings.table.ruleFrom", { networks: "192.0.2.53" }) +
      words("settings.table.ruleAndKey", { keys: "a.example, b.example" }),
  )
})

test("the panel shows a rule of the DNS settings with from null and a key", async () => {
  playServer({ transfer: null, notify: [] }, [
    { from: null, key: ["dns.example"] },
    { from: ["198.51.100.0/28"], key: null },
  ])
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  assert.equal(await lineOf("dns.example"), words("settings.table.ruleKey_one", { keys: "dns.example" }))
  assert.equal(await lineOf("198.51.100.0/28"), words("settings.table.ruleFrom", { networks: "198.51.100.0/28" }))
})

test("the drawer adds, changes and removes keys, and a rule of keys alone sends no from", async () => {
  const user = userEvent.setup()
  const replication = {
    transfer: {
      allow: [
        { key: ["xfr.example"] },
        { from: ["192.0.2.53"], key: ["a.example", "b.example"] },
        { from: ["198.51.100.0/28"], key: ["old.example"] },
      ],
    },
    notify: [],
  }
  const { calls } = playServer(replication)
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  await user.click(await screen.findByRole("button", { name: words("zones.edit.edit") }))
  const drawer = await screen.findByRole("dialog")
  const rule = (number: number) =>
    within(drawer).getByRole("group", { name: words("zones.transfers.rule", { number: String(number) }) })
  const networks = (number: number) =>
    within(rule(number)).getByRole("textbox", { name: words("zones.transfers.networks") }) as HTMLTextAreaElement
  const keys = (number: number) =>
    within(rule(number)).getByRole("textbox", {
      name: words("settingsTableMembers.zones.transfer.allow.key.label"),
    }) as HTMLTextAreaElement
  // Each rule opens with its keys, one on each line, and a key is no condition that the console
  // does not know.
  assert.deepEqual(
    [1, 2, 3].map((number) => keys(number).value),
    ["xfr.example", "a.example\nb.example", "old.example"],
  )
  assert.equal(networks(1).value, "")
  assert.equal(within(drawer).queryAllByText(words("zones.transfers.moreConditions")).length, 0)
  // Change the key of rule 1, take the networks out of rule 2, remove the key of rule 3, and add
  // a rule with a network and a key.
  await user.clear(keys(1))
  await user.type(keys(1), "other.example")
  await user.clear(networks(2))
  await user.clear(keys(3))
  await user.click(within(drawer).getByRole("button", { name: words("zones.transfers.addRule") }))
  await user.type(networks(4), "203.0.113.7")
  await user.type(keys(4), "new.example")
  await user.click(within(drawer).getByRole("button", { name: words("zones.transfers.review") }))
  // The review shows the keys of the new value.
  await within(drawer).findByText(words("settings.reviewNew"))
  for (const line of [
    words("settings.table.ruleKey_one", { keys: "other.example" }),
    words("settings.table.ruleKey", { keys: "a.example, b.example" }),
    words("settings.table.ruleFrom", { networks: "203.0.113.7" }) +
      words("settings.table.ruleAndKey_one", { keys: "new.example" }),
  ]) {
    assert.ok(drawer.textContent?.includes(line), line)
  }
  await user.click(within(drawer).getByRole("button", { name: words("settings.save") }))
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/zones/home").length, 1))
  const [patch] = callsTo(calls, "PATCH", "/api/zones/home")
  assert.deepEqual(JSON.parse(String(patch?.init.body)), {
    "transfer.allow": [
      { key: ["other.example"] },
      { key: ["a.example", "b.example"] },
      { from: ["198.51.100.0/28"] },
      { from: ["203.0.113.7"], key: ["new.example"] },
    ],
  })
})

test("Review on a rule with no network and no key asks for one under its networks", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({ transfer: { allow: [{ key: ["xfr.example"] }] }, notify: [] })
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  await user.click(await screen.findByRole("button", { name: words("zones.edit.edit") }))
  const drawer = await screen.findByRole("dialog")
  await user.clear(
    within(drawer).getByRole("textbox", { name: words("settingsTableMembers.zones.transfer.allow.key.label") }),
  )
  await user.click(within(drawer).getByRole("button", { name: words("zones.transfers.review") }))
  await within(drawer).findByText(words("zones.transfers.noNetwork"))
  // The focus goes to the networks of the rule.
  assert.equal(document.activeElement?.id, "transfers-rule-0")
  assert.equal(callsTo(calls, "PATCH", "/api/zones/home").length, 0)
})

// The drawer of a zone with one rule of a key alone, open.
async function openedDrawer(saved?: () => Response) {
  const user = userEvent.setup()
  const { calls } = playServer({ transfer: { allow: [{ key: ["xfr.example"] }] }, notify: [] }, [], saved)
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  await user.click(await screen.findByRole("button", { name: words("zones.edit.edit") }))
  const drawer = await screen.findByRole("dialog")
  const rule = within(drawer).getByRole("group", { name: words("zones.transfers.rule", { number: "1" }) })
  const keys = within(rule).getByRole("textbox", { name: words("settingsTableMembers.zones.transfer.allow.key.label") })
  return { user, calls, drawer, rule, keys }
}

test("Review on a rule of 9 keys names the limit of 8 inside the rule, at its Keys", async () => {
  const { user, calls, drawer, rule, keys } = await openedDrawer()
  await user.clear(keys)
  await user.type(keys, Array.from({ length: 9 }, (_, index) => `k${index}.example`).join("{Enter}"))
  await user.click(within(drawer).getByRole("button", { name: words("zones.transfers.review") }))
  await within(rule).findByText(words("zones.transfers.tooManyKeys").replace("{{count, number}}", "8"))
  assert.equal(document.activeElement?.id, "transfers-rule-0-keys")
  assert.equal(callsTo(calls, "PATCH", "/api/zones/home").length, 0)
})

test("a 422 at transfer.allow[0].key[0] shows the words of the server inside the rule, at its Keys", async () => {
  const detail = "names a key of a name that is not a domain name"
  const { user, drawer, keys } = await openedDrawer(() =>
    problem(422, {
      type: "/problems/invalid-configuration",
      title: "The configuration would not be valid",
      detail,
      setting: "transfer.allow[0].key[0]",
    }),
  )
  await user.clear(keys)
  await user.type(keys, "bad..name")
  await user.click(within(drawer).getByRole("button", { name: words("zones.transfers.review") }))
  await user.click(await within(drawer).findByRole("button", { name: words("settings.save") }))
  // The form comes back as a new form, so the rule is found again.
  await within(drawer).findByText(detail)
  const rule = within(drawer).getByRole("group", { name: words("zones.transfers.rule", { number: "1" }) })
  assert.equal(within(rule).getAllByText(detail).length, 1)
  assert.equal(document.activeElement?.id, "transfers-rule-0-keys")
})

test("the drawer edits the pins and the switch of TLS or QUIC, and a rule of pins alone sends no from", async () => {
  const user = userEvent.setup()
  const replication = {
    transfer: {
      allow: [
        { client_certificate: [PIN], encrypted: true },
        { from: ["192.0.2.53"], encrypted: false },
      ],
    },
    notify: [],
  }
  const { calls } = playServer(replication)
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  // The panel shows the pin and the channel of rule 1.
  assert.equal(
    await lineOf(PIN),
    words("settings.table.rulePin_one", { pins: PIN }) + words("settings.table.ruleEncrypted"),
  )
  await user.click(await screen.findByRole("button", { name: words("zones.edit.edit") }))
  const drawer = await screen.findByRole("dialog")
  const rule = (number: number) =>
    within(drawer).getByRole("group", { name: words("zones.transfers.rule", { number: String(number) }) })
  const pins = (number: number) =>
    within(rule(number)).getByRole("textbox", {
      name: words("settingsTableMembers.zones.transfer.allow.client_certificate.label"),
    }) as HTMLTextAreaElement
  const channel = (number: number) =>
    within(rule(number)).getByRole("switch", {
      name: words("settingsTableMembers.zones.transfer.allow.encrypted.label"),
    })
  assert.equal(pins(1).value, PIN)
  assert.equal(channel(1).getAttribute("aria-checked"), "true")
  assert.equal(pins(2).value, "")
  assert.equal(channel(2).getAttribute("aria-checked"), "false")
  // The two members are no conditions that the console does not show.
  assert.equal(within(drawer).queryAllByText(words("zones.transfers.moreConditions")).length, 0)
  // Rule 1 goes over any channel, and rule 2 asks for TLS or QUIC.
  await user.click(channel(1))
  await user.click(channel(2))
  await user.click(within(drawer).getByRole("button", { name: words("zones.transfers.review") }))
  await within(drawer).findByText(words("settings.reviewNew"))
  assert.ok(
    drawer.textContent?.includes(
      words("settings.table.ruleFrom", { networks: "192.0.2.53" }) + words("settings.table.ruleEncrypted"),
    ),
  )
  await user.click(within(drawer).getByRole("button", { name: words("settings.save") }))
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/zones/home").length, 1))
  const [patch] = callsTo(calls, "PATCH", "/api/zones/home")
  assert.deepEqual(JSON.parse(String(patch?.init.body)), {
    "transfer.allow": [{ client_certificate: [PIN] }, { from: ["192.0.2.53"], encrypted: true }],
  })
})

test("a 422 at transfer.allow[0].client_certificate[0] shows the words of the server at the pins of the rule", async () => {
  const detail = '"abc" is not a pin. A pin is the SHA-256 of the SubjectPublicKeyInfo of a certificate'
  const user = userEvent.setup()
  playServer({ transfer: { allow: [{ key: ["xfr.example"], encrypted: false }] }, notify: [] }, [], () =>
    problem(422, {
      type: "/problems/invalid-configuration",
      title: "The configuration would not be valid",
      detail,
      setting: "transfer.allow[0].client_certificate[0]",
    }),
  )
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=settings" })
  await documentSettled(queryClient, "loaded")
  await user.click(await screen.findByRole("button", { name: words("zones.edit.edit") }))
  const drawer = await screen.findByRole("dialog")
  await user.type(
    within(drawer).getByRole("textbox", {
      name: words("settingsTableMembers.zones.transfer.allow.client_certificate.label"),
    }),
    "abc",
  )
  await user.click(within(drawer).getByRole("button", { name: words("zones.transfers.review") }))
  await user.click(await within(drawer).findByRole("button", { name: words("settings.save") }))
  await within(drawer).findByText(detail)
  assert.equal(document.activeElement?.id, "transfers-rule-0-pins")
})
