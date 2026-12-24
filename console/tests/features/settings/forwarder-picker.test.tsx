// The picker of the public forwarders of features/settings/forwarder-picker.tsx, rendered in its
// drawer. Enter in "Find a
// service" sends nothing and picks nothing, because the picker has no form element, and each link
// that opens a new tab has rel="noopener noreferrer". GET /api/forwarders/catalog is a stub. Each
// assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ForwarderDrawer } from "@/features/settings/forwarder-picker"
import type { PickChange } from "@/features/settings/catalog"
import { makeQueryClient } from "@/lib/api/query-client"

import { json } from "../../helpers.ts"
import { serve } from "../../page-mocks.tsx"

const QUAD9 = {
  id: "quad9-secure",
  operator: "Quad9",
  service: "Quad9 Secure",
  filters: ["malware"],
  dnssec: "yes",
  ecs: "no",
  entries: [{ transport: "tls", entries: ["tls://dns.quad9.net (9.9.9.9, 149.112.112.112)"] }],
  privacy: "https://quad9.net/privacy/policy/",
  homepage: "https://quad9.net/",
  as_of: "2026-11-01",
  in_use: [],
  usable: ["tls"],
}
const PLAIN = { ...QUAD9, id: "another", operator: "Another Ltd.", service: "1.1.1.1", privacy: null, homepage: null }

function renderPicker(uses: PickChange[][], catalog: unknown[] = [QUAD9, PLAIN]) {
  const calls = serve(({ url }) =>
    url.endsWith("/api/forwarders/catalog") ? json(catalog) : new Response(null, { status: 404 }),
  )
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <ForwarderDrawer
        open
        target="forwarders"
        list=""
        resolution="forward"
        onClose={() => undefined}
        onUse={(changes) => uses.push(changes)}
      />
    </QueryClientProvider>,
  )
  return calls
}

test("Enter in Find a service sends nothing, picks nothing and keeps the drawer open", async () => {
  const user = userEvent.setup()
  const uses: PickChange[][] = []
  const calls = renderPicker(uses)
  const drawer = await screen.findByRole("dialog", { name: "Add a public forwarder" })
  const find = await within(drawer).findByRole("searchbox", { name: "Find a service" })
  await within(drawer).findByRole("radio", { name: "Quad9 Secure" })
  await user.type(find, "quad{Enter}")
  assert.equal(drawer.querySelector("form") === null, true, "the picker sits in a form")
  assert.deepEqual(uses, [])
  assert.deepEqual(
    within(drawer)
      .getAllByRole("radio")
      .map((radio) => `${radio.getAttribute("aria-label") ?? ""}${radio.getAttribute("aria-checked")}`),
    ["false"],
  )
  assert.equal(screen.queryByRole("dialog", { name: "Add a public forwarder" }) !== null, true)
  assert.deepEqual(
    calls.map((call) => `${call.init.method} ${call.url.split("?")[0]}`),
    ["GET /api/forwarders/catalog"],
  )
})

test("a picked service has no form, and each of its links that opens a new tab has no opener and no referrer", async () => {
  const user = userEvent.setup()
  renderPicker([])
  const drawer = await screen.findByRole("dialog", { name: "Add a public forwarder" })
  await user.click(await within(drawer).findByRole("radio", { name: "Quad9 Secure" }))
  await within(drawer).findByRole("link", { name: "Privacy policy (opens in a new tab)" })
  assert.equal(drawer.querySelector("form") === null, true, "the picked service sits in a form")
  const tabs = [...drawer.querySelectorAll('a[target="_blank"]')]
  assert.deepEqual(
    tabs.map((link) => `${link.textContent}: ${link.getAttribute("rel")}`),
    ["Privacy policy (opens in a new tab): noopener noreferrer", "Home page (opens in a new tab): noopener noreferrer"],
  )
})

// Behind a proxy, the server takes no transport over QUIC. The radio is off with its reason, and the
// first transport that the server takes is picked.
const QUIC = { transport: "quic", entries: ["quic://dns.quad9.net (9.9.9.9)"] }

test("a transport that the server does not take is off with its reason, and the next one is picked", async () => {
  const user = userEvent.setup()
  const uses: PickChange[][] = []
  renderPicker(uses, [{ ...QUAD9, entries: [QUIC, { transport: "udp", entries: ["9.9.9.9:53"] }], usable: ["udp"] }])
  const drawer = await screen.findByRole("dialog", { name: "Add a public forwarder" })
  await user.click(await within(drawer).findByRole("radio", { name: "Quad9 Secure" }))
  const quic = await within(drawer).findByRole("radio", { name: "DNS over QUIC (DoQ)" })
  assert.equal(quic.getAttribute("aria-disabled"), "true")
  assert.equal(
    (quic.getAttribute("aria-describedby") ?? "")
      .split(" ")
      .map((id) => document.getElementById(id)?.textContent)
      .join(" "),
    'Encrypted, on port 853, over QUIC. Not available now. The forwarders of this node go through the proxy of "Proxy address" in This node, and a proxy cannot carry QUIC.',
  )
  await user.click(quic)
  await user.click(within(drawer).getByRole("button", { name: "Use this forwarder" }))
  assert.deepEqual(uses, [[{ key: "forwarders", input: "9.9.9.9:53" }]])
})

test("a service with no transport that the server takes shows its facts, and cannot be used", async () => {
  const user = userEvent.setup()
  const uses: PickChange[][] = []
  renderPicker(uses, [{ ...QUAD9, entries: [QUIC], usable: [] }, PLAIN])
  const drawer = await screen.findByRole("dialog", { name: "Add a public forwarder" })
  await user.click(await within(drawer).findByRole("radio", { name: "Quad9 Secure" }))
  await within(drawer).findByRole("radio", { name: "DNS over QUIC (DoQ)" })
  const use = within(drawer).getByRole("button", { name: "Use this forwarder" })
  assert.equal(use.hasAttribute("disabled"), true)
  assert.equal(within(drawer).queryByText("These entries go into Forwarders:") === null, true)
  await user.click(use)
  assert.deepEqual(uses, [])
  await user.click(within(drawer).getByRole("radio", { name: "1.1.1.1" }))
  assert.equal(use.hasAttribute("disabled"), false)
})
