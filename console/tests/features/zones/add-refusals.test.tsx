// The refusals of "Add zone" that name a field of a primary or a server of a stub, through the Zones
// page: AddZoneDialog of features/zones/add-dialog.tsx. The words of the server stand under the field
// that it names, the focus goes there, and a refusal of a field that does not show goes above the
// fields. Each assert compares a text or a count, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Zones } from "@/features/zones/page"

import { english, json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values: Record<string, string | number> = {}) =>
  Object.entries(values).reduce(
    (text, [name, value]) => text.replace(`{{${name}}}`, String(value)),
    String(english(key)),
  )

const DETAIL = "the server says why"
const UNREADABLE = "/problems/unreadable-body"
// The words of the server for an address that does not read.
const BODY_TITLE = "The body is not one this route can use"
const BODY_DETAIL =
  "a member of the body is not a value that it takes. This error repeats no part of the value. At line 1, column 97"

// Opens "Add zone" on a server that refuses each add with `setting`, or with none, and types the name of the zone.
async function openAdd(setting?: string, type = "/problems/new-zone") {
  const { calls } = serve((request, path) => {
    if (path !== "/api/zones") return undefined
    if (request.method === "GET") return json([])
    if (type === UNREADABLE) return problem(422, { type, title: BODY_TITLE, detail: BODY_DETAIL, setting })
    return problem(422, { type, title: "Refused", detail: DETAIL, setting })
  })
  const user = userEvent.setup()
  renderPage(Zones, { route: "zones", at: "/zones/" })
  // An empty list offers the button twice.
  const [open] = await screen.findAllByRole("button", { name: words("zones.add") })
  assert.ok(open)
  await user.click(open)
  const drawer = await screen.findByRole("dialog")
  await user.type(box(drawer, words("zones.name")), "corp.example")
  const send = async (said = DETAIL) => {
    await user.click(within(drawer).getByRole("button", { name: words("zones.add") }))
    await within(drawer).findByText(new RegExp(said))
  }
  return { user, drawer, calls, send }
}

const box = (drawer: HTMLElement, name: string) => within(drawer).getByRole("textbox", { name })
const boxes = (drawer: HTMLElement) => within(drawer).getAllByRole("textbox")
// The names of the fields that are invalid, by the label of each.
const invalid = (drawer: HTMLElement) =>
  boxes(drawer)
    .filter((each) => each.getAttribute("aria-invalid") === "true")
    .map((each) => drawer.querySelector(`label[for="${each.id}"]`)?.textContent)
// The text that describes a field to a screen reader.
const described = (field: HTMLElement) =>
  (field.getAttribute("aria-describedby") ?? "")
    .split(" ")
    .map((id) => document.getElementById(id)?.textContent)
    .join(" ")
const focused = () => document.activeElement?.id

test.each([
  ["name_server", "zones.nameServer"],
  ["addresses", "zones.addresses"],
])("a refusal of %s shows under its field, with the focus on it", async (setting, label) => {
  const { drawer, send } = await openAdd(setting)
  await send()
  assert.deepEqual(invalid(drawer), [words(label)])
  const field = box(drawer, words(label))
  assert.equal(described(field).includes(`Refused: ${DETAIL}`), true)
  await waitFor(() => assert.equal(focused(), field.id))
})

test("a refusal of the addresses goes above the fields where the form does not show them", async () => {
  const { user, drawer, send } = await openAdd("addresses")
  await user.type(box(drawer, words("zones.nameServer")), "ns.example.net")
  await send()
  assert.deepEqual(invalid(drawer), [])
  await waitFor(() => assert.equal(focused(), "add-zone-problem"))
})

const NO_ADDRESS = "Entry 2 is not an IP address."
const SERVER_WORDS = /\bbody\b|line 1/

test("an address that does not read shows under Addresses with the number of its line", async () => {
  const { user, drawer, send } = await openAdd("addresses[1]", UNREADABLE)
  const field = box(drawer, words("zones.addresses"))
  await user.type(field, "192.168.1.3{Enter}192.168.1.300")
  await send(NO_ADDRESS)
  assert.deepEqual(invalid(drawer), [words("zones.addresses")])
  assert.equal(described(field).endsWith(NO_ADDRESS), true)
  assert.doesNotMatch(drawer.textContent ?? "", SERVER_WORDS)
  await waitFor(() => assert.equal(focused(), field.id))
})

// An older server names no place of a value that does not read.
test("a refusal of a body that does not read marks no field and goes above the fields", async () => {
  const { user, drawer, send } = await openAdd(undefined, UNREADABLE)
  await user.type(box(drawer, words("zones.addresses")), "192.168.1.300")
  await send("At line 1, column 97")
  assert.deepEqual(invalid(drawer), [])
  await waitFor(() => assert.equal(focused(), "add-zone-problem"))
})

// Opens a stub with four rows of servers, the second one with no name.
async function openStub(setting: string, type?: string) {
  const add = await openAdd(setting, type)
  const { user, drawer } = add
  await user.click(within(drawer).getByText(words("zones.kindWord.stub")))
  await user.click(within(drawer).getByRole("radio", { name: words("zones.stub.listed") }))
  for (let more = 0; more < 3; more++) {
    await user.click(within(drawer).getByRole("button", { name: words("zones.stub.addServer") }))
  }
  for (const [number, name] of [
    [1, "a.example.net"],
    [3, "b.example.net"],
    [4, "c.example.net"],
  ] as const) {
    await user.type(box(drawer, server(number)), name)
  }
  return add
}
const server = (number: number) => words("zones.stub.server", { number })

test("a refusal of the third server marks the third row with a name", async () => {
  const { drawer, calls, send } = await openStub("servers[2].name")
  await send()
  const [call] = callsTo(calls, "POST", "/api/zones")
  const body = JSON.parse(String(call?.init.body)) as { servers: { name: string }[] }
  assert.equal(body.servers[2]?.name, "c.example.net")
  assert.deepEqual(invalid(drawer), [server(4)])
  assert.equal(described(box(drawer, server(4))).includes(`Refused: ${DETAIL}`), true)
  await waitFor(() => assert.equal(focused(), box(drawer, server(4)).id))
})

test("an address of a server that does not read marks the addresses of its row, not its name", async () => {
  const { user, drawer, send } = await openStub("servers[1].addresses[1]", UNREADABLE)
  // The names inside the zone have a field for their addresses. The second row has no name.
  await user.type(box(drawer, server(1)), ".corp.example")
  await user.type(box(drawer, server(3)), ".corp.example")
  const addresses = () => within(drawer).getAllByRole("textbox", { name: words("zones.stub.serverAddresses") })
  const [first, second] = addresses()
  assert.ok(first && second)
  await user.type(first, "10.0.0.1")
  await user.type(second, "10.0.0.2{Enter}10.0.0.300")
  await send(NO_ADDRESS)
  assert.deepEqual(
    addresses().map((each) => each.getAttribute("aria-invalid")),
    [null, "true"],
  )
  assert.deepEqual(invalid(drawer), [words("zones.stub.serverAddresses")])
  assert.equal(described(second).endsWith(NO_ADDRESS), true)
  assert.doesNotMatch(drawer.textContent ?? "", SERVER_WORDS)
  await waitFor(() => assert.equal(focused(), second.id))
  await user.type(second, "{Backspace}")
  assert.deepEqual(invalid(drawer), [])
})

// Without the clear, the words would stand at the server that moves into the row.
test("a removed row clears the refusal of a server, and so does a new name", async () => {
  const { user, drawer, send } = await openStub("servers[1].name")
  await send()
  assert.deepEqual(invalid(drawer), [server(3)])
  await user.click(within(drawer).getByRole("button", { name: words("zones.stub.removeServer", { number: 2 }) }))
  assert.deepEqual(invalid(drawer), [])
  assert.equal(within(drawer).queryAllByText(new RegExp(DETAIL)).length, 0)
  await send()
  assert.deepEqual(invalid(drawer), [server(2)])
  await user.type(box(drawer, server(2)), "x")
  assert.deepEqual(invalid(drawer), [])
})

test.each(["servers", "servers[9].name", "kind"])(
  "a refusal of %s has no row, so it goes above the fields",
  async (at) => {
    const { drawer, send } = await openStub(at)
    await send()
    assert.deepEqual(invalid(drawer), [])
    await waitFor(() => assert.equal(focused(), "add-zone-problem"))
  },
)
