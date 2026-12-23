// "Add zone" for a secondary, through the Zones page: AddZoneDialog and SecondarySource of
// features/zones/. The body holds what the user set alone, and each refusal of the server shows
// under the field that its setting names, with the focus there.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Zones } from "@/features/zones/page"

import { english, json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

// Each assert compares a text or a count, never an element.

const words = (key: string) => String(english(key))

const PINS = "zones.newSecondary.pins"
const PRIMARIES = "zones.stub.primaries"
const KEY = "zones.newSecondary.primaryKey"
const CERTIFICATE = "zones.newSecondary.clientCertificate"

// The Zones page with no zone, and the answer of the server to POST /api/zones.
function playServer(added: () => Response) {
  const { calls } = serve((request, path) => {
    if (path !== "/api/zones") return undefined
    return request.method === "POST" ? added() : json([])
  })
  return calls
}

// The words of the server. A body that names `primary_pins` or `client_certificate` gets RAW_WORDS
// as the detail of almost each refusal.
const TITLE = "The configuration would not be valid"
const RAW_WORDS =
  "the body is refused, as the type of this answer says. The body names a setting of transfers over TLS, so this answer repeats no part of it. Check each member against the reference of this route"
const NO_PIN =
  "is not a pin. A pin is the SHA-256 of the SubjectPublicKeyInfo of a certificate, in padded standard base64: 44 characters"
const NO_ADDRESS =
  '"10.0.0.300" is not an address. Write an IP address, with a port after it or left out to use 53. A name is not accepted, because resolving one needs the resolver this file configures'

const refuse = (setting: string, detail: string) => () =>
  problem(422, { type: "/problems/invalid-configuration", title: TITLE, detail, setting })

// Opens "Add zone", chooses "Secondary" and types a name and a primary. Gives the drawer.
async function openSecondary() {
  const user = userEvent.setup()
  renderPage(Zones, { route: "zones", at: "/zones/" })
  const [add] = await screen.findAllByRole("button", { name: words("zones.add") })
  assert.ok(add !== undefined)
  await user.click(add)
  const drawer = await screen.findByRole("dialog")
  await user.click(within(drawer).getByText(words("zones.kindWord.secondary")))
  await user.type(within(drawer).getByRole("textbox", { name: words("zones.name") }), "corp.example")
  const send = () => user.click(within(drawer).getByRole("button", { name: words("zones.add") }))
  return { user, drawer, send }
}

async function bodyOf(calls: ReturnType<typeof playServer>) {
  await waitFor(() => assert.equal(callsTo(calls, "POST", "/api/zones").length, 1))
  return JSON.parse(String(callsTo(calls, "POST", "/api/zones")[0]?.init.body)) as unknown
}

test("a secondary sends each field that the user set, and the panel closes", async () => {
  const calls = playServer(() => json({ command: "api:9", revision: 9, warnings: [] }))
  const { user, drawer, send } = await openSecondary()
  await user.type(
    within(drawer).getByRole("textbox", { name: words(PRIMARIES) }),
    "tls://ns1.corp.example (10.0.0.53){Enter}quic://10.0.0.54",
  )
  await user.type(within(drawer).getByRole("textbox", { name: words(KEY) }), "xfr.corp.example")
  await user.click(within(drawer).getByRole("radio", { name: "require" }))
  await user.type(within(drawer).getByRole("textbox", { name: words(PINS) }), "pin-one")
  await user.click(within(drawer).getByRole("switch", { name: words(CERTIFICATE) }))
  await send()
  assert.deepEqual(await bodyOf(calls), {
    name: "corp.example",
    id: "corp-example",
    kind: "secondary",
    primaries: ["tls://ns1.corp.example (10.0.0.53)", "quic://10.0.0.54"],
    primary_key: "xfr.corp.example",
    zonemd: "require",
    primary_pins: ["pin-one"],
    primary_client_certificate: true,
  })
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
})

for (const [setting, role, name, detail, lead] of [
  ["primaries[0]", "textbox", PRIMARIES, NO_ADDRESS, `${TITLE}. Entry 1: `],
  ["primary_key", "textbox", KEY, '"bad..key" is not a domain name. Write it as labels joined by dots', `${TITLE}: `],
  ["primary_pins", "textbox", PINS, RAW_WORDS, `${words("zones.newSecondary.plainPins")} ${TITLE}: `],
  [
    "primary_client_certificate",
    "switch",
    CERTIFICATE,
    RAW_WORDS,
    `${words("zones.newSecondary.plainCertificate")} ${TITLE}: `,
  ],
] as const) {
  test(`a refusal of ${setting} shows under its field, with the focus there`, async () => {
    playServer(refuse(setting, detail))
    const { drawer, send } = await openSecondary()
    await send()
    const text = await within(drawer).findByText(lead + detail)
    const field = within(drawer).getByRole(role, { name: words(name) })
    assert.equal(field.getAttribute("aria-invalid"), "true")
    assert.ok(field.getAttribute("aria-describedby")?.split(" ").includes(text.id))
    await waitFor(() => assert.equal(document.activeElement?.id, field.id))
    // No other field holds the words, and nothing shows above the fields.
    assert.equal(within(drawer).getAllByText(detail, { exact: false }).length, 1)
    assert.ok(document.getElementById("add-zone-problem") === null)
  })
}

// Primaries over TLS take pins, so the words name the entry and give no reason of the console.
for (const detail of [NO_PIN, RAW_WORDS]) {
  test(`a refusal of the second pin names its entry: ${detail.slice(0, 20)}`, async () => {
    playServer(refuse("primary_pins[1]", detail))
    const { user, drawer, send } = await openSecondary()
    await user.type(within(drawer).getByRole("textbox", { name: words(PRIMARIES) }), "tls://10.0.0.53")
    await user.type(within(drawer).getByRole("textbox", { name: words(PINS) }), "pin-one{Enter}pin-two")
    await send()
    const text = await within(drawer).findByText(`${TITLE}. Entry 2: ${detail}`)
    const pins = within(drawer).getByRole("textbox", { name: words(PINS) })
    assert.ok(pins.getAttribute("aria-describedby")?.split(" ").includes(text.id))
  })
}

test("an id in use says so under Id, also where the body holds pins", async () => {
  const title = "A zone of this id exists"
  playServer(() => problem(409, { type: "/problems/zone-exists", title, detail: RAW_WORDS, setting: "id" }))
  const { drawer, send } = await openSecondary()
  await send()
  const text = await within(drawer).findByText(`${title}: ${RAW_WORDS}`)
  const id = within(drawer).getByRole("textbox", { name: words("zones.id") })
  assert.ok(id.getAttribute("aria-describedby")?.split(" ").includes(text.id))
})

test("a refusal of zonemd shows under the choices, and the focus goes to its words", async () => {
  const detail = "zonemd takes off, verify or require"
  playServer(refuse("zonemd", detail))
  const { drawer, send } = await openSecondary()
  await send()
  const text = await within(drawer).findByText(`${TITLE}: ${detail}`)
  await waitFor(() => assert.equal(document.activeElement?.id, text.id))
  const group = within(drawer).getByRole("radiogroup", { name: words("zones.newSecondary.zonemd") })
  assert.ok(group.getAttribute("aria-describedby")?.split(" ").includes(text.id))
})

test("a refusal of the primaries of a stub stays above the fields", async () => {
  const detail = "the primaries of the stub do not read"
  playServer(refuse("primaries[0]", detail))
  const { user, drawer, send } = await openSecondary()
  await user.click(within(drawer).getByText(words("zones.kindWord.stub")))
  await send()
  await within(drawer).findByText(detail)
  await waitFor(() => assert.equal(document.activeElement?.id, "add-zone-problem"))
})
