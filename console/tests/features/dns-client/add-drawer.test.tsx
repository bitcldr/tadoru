// "Add to a zone" of the DNS client, AddToZone of features/dns-client/add-drawer.tsx, rendered. The
// drawer offers each record that a zone can take, hands the id of the zone and the zone lines of
// the picked records to the page of the zone, and nothing else, then opens that page. A record
// line holds the tips of TTL and of the type, which are buttons, so no line sits inside the label
// of its box. The rules are pure functions of features/dns-client/zone-pick.ts, with their tests
// in zone-pick.test.ts. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { AddToZone } from "@/features/dns-client/add-drawer"
import i18n from "@/i18n"
import type { DnsClientMessage } from "@/lib/api/dns-client"
import { makeQueryClient } from "@/lib/api/query-client"
import type { RecordsHanded } from "@/lib/records-handoff"

import { json } from "../../helpers.ts"
import { serve } from "../../render-page.tsx"

// Each hand-over and each move of the drawer.
const seen = vi.hoisted(() => ({ handed: [] as unknown[], moves: [] as unknown[] }))

vi.mock("@/contexts/records-handoff", () => ({
  useRecordsHandoff: () => ({
    held: null,
    give: (handed: unknown) => seen.handed.push(handed),
    release: () => undefined,
  }),
}))
vi.mock("@/contexts/session", () => ({ useSession: () => ({ identity: { id: "1", user: "ada", role: "admin" } }) }))
vi.mock("@tanstack/react-router", async (original) => ({
  ...(await original<typeof import("@tanstack/react-router")>()),
  useNavigate: () => (options: unknown) => {
    seen.moves.push(options)
    return Promise.resolve()
  },
}))

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

// Two records of the answer and one of the authority that a zone can take, and one that it
// cannot.
const MESSAGE: DnsClientMessage = {
  id: 1,
  opcode: "QUERY",
  rcode: "NOERROR",
  flags: { qr: true, aa: true, tc: false, rd: true, ra: true, ad: false, cd: false },
  counts: { question: 1, answer: 2, authority: 1, additional: 0 },
  question: [{ name: "www.home.arpa.", class: "IN", type: "A" }],
  answer: [
    {
      owner: "www.home.arpa.",
      ttl: 300,
      class: "IN",
      type: "A",
      data: "192.0.2.1",
      zone_line: "www 300 IN A 192.0.2.1",
    },
    {
      owner: "www.home.arpa.",
      ttl: 300,
      class: "IN",
      type: "A",
      data: "192.0.2.2",
      zone_line: "www 300 IN A 192.0.2.2",
    },
  ],
  authority: [
    {
      owner: "home.arpa.",
      ttl: 3600,
      class: "IN",
      type: "NS",
      data: "ns.home.arpa.",
      zone_line: "@ 3600 IN NS ns.home.arpa.",
    },
    {
      owner: "home.arpa.",
      ttl: 3600,
      class: "IN",
      type: "SOA",
      data: "ns.home.arpa. admin.home.arpa. 1 7200 900 1209600 3600",
      not_addable: "soa",
    },
  ],
  additional: [],
}

const ZONES = [
  { id: "home-arpa", name: "home.arpa.", kind: "primary", enabled: true },
  { id: "arpa", name: "arpa.", kind: "primary", enabled: true },
]

async function openDrawer() {
  seen.handed.length = 0
  seen.moves.length = 0
  serve((request, path) => (request.method === "GET" && path === "/api/zones" ? json(ZONES) : undefined))
  const user = userEvent.setup()
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <AddToZone message={MESSAGE} />
    </QueryClientProvider>,
  )
  await user.click(screen.getByRole("button", { name: words("dnsClient.add.open") }))
  const drawer = await screen.findByRole("dialog", { name: words("dnsClient.add.title") })
  await within(drawer).findByRole("combobox", { name: words("dnsClient.add.zone") })
  return { user, drawer }
}

test("the drawer hands the id of the zone and the zone lines of the picked records alone, then opens the zone", async () => {
  const { user, drawer } = await openDrawer()
  const boxes = within(drawer).getAllByRole("checkbox")
  assert.equal(boxes.length, 3)
  // The records of the answer start picked, and the zone that holds every picked name is chosen.
  assert.deepEqual(
    boxes.map((box) => box.getAttribute("aria-checked")),
    ["true", "true", "false"],
  )
  await user.click(boxes[1] as HTMLElement)
  await user.click(boxes[2] as HTMLElement)
  await user.click(within(drawer).getByRole("button", { name: words("dnsClient.add.submit", { count: 2 }) }))
  await waitFor(() => assert.equal(seen.handed.length, 1))
  const handed = seen.handed[0] as RecordsHanded
  assert.deepEqual(Object.keys(handed), ["zone", "lines"])
  assert.deepEqual(handed, { zone: "home-arpa", lines: ["www 300 IN A 192.0.2.1", "@ 3600 IN NS ns.home.arpa."] })
  assert.deepEqual(seen.moves, [{ to: "/zones/$id/", params: { id: "home-arpa" } }])
})

test("no record line of the drawer sits inside a label, and each box takes its name from its line", async () => {
  const { user, drawer } = await openDrawer()
  const boxes = within(drawer).getAllByRole("checkbox")
  for (const box of boxes) {
    const line = document.getElementById(box.getAttribute("aria-labelledby") ?? "")
    assert.ok(line, "a box takes no name from a line")
    assert.ok(line.closest("label") === null, "a record line sits inside a label")
  }
  assert.equal(drawer.querySelectorAll("label [data-slot='popover-trigger'], label button").length, 0)
  // A click on the tip of TTL opens it, and leaves the box alone.
  const line = document.getElementById(boxes[0]?.getAttribute("aria-labelledby") ?? "")
  await user.click(within(line as HTMLElement).getByRole("button", { name: words("recordLine.ttl") }))
  await screen.findByText(words("dnsClient.ttlInfo"))
  assert.equal(boxes[0]?.getAttribute("aria-checked"), "true")
})
