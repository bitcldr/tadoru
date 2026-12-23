// The tab "Without a name" of the devices page, and the link of another page that names an address:
// the addresses of the statistics that no device has, each with "Name this device", which opens the
// form of a new device with the address. The server is a stub of fetch.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { Devices } from "@/features/devices/page"
import { makeQueryClient } from "@/lib/api/query-client"

import { english, json, problem, serverTag } from "../../helpers.ts"
import { address, serve, session } from "../../page-mocks.tsx"

vi.mock("@tanstack/react-router", async (original) => (await import("../../page-mocks.tsx")).router(await original()))
vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/session", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/unsaved", () => import("../../page-mocks.tsx"))

const word = (key: string) => String(english(key))
const DEFAULT = { name: "default", sources: "all", resolved_sources: [], blocking: true, blocks: 0, allows: 0 }
const LAPTOP = { name: "laptop", addresses: ["192.0.2.10"] }
const RANKS = [
  { key: "192.0.2.10", queries: 90, blocked: 0 },
  { key: "192.0.2.30", queries: 1240, blocked: 0 },
  { key: "192.0.2.31", queries: 12, blocked: 0 },
  { key: "other", queries: 3, blocked: 0 },
]

beforeEach(() => void (session.role = "admin"))

async function mount(at: Record<string, string> = {}, client: Record<string, unknown>[] = [LAPTOP], ranks = RANKS) {
  address.reset()
  const calls = serve(({ method, url }) => {
    if (method === "GET" && url === "/api/clients") {
      const clients = client.map((each) => ({ group: "default", addresses: [], subnets: [], arrived_on: [], ...each }))
      return json({ clients, file: { client, group: [] }, groups: [DEFAULT] }, 200, { etag: serverTag(3) })
    }
    if (method === "GET" && url.startsWith("/api/stats/top?")) {
      return json({ ranks, counting: false, names_missing: false, names_since: 0 })
    }
    return problem(404, { type: "about:blank", title: "Not Found" })
  })
  address.move(at)
  await waitFor(() => assert.deepEqual(address.get(), at))
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <Devices />
    </QueryClientProvider>,
  )
  // A form that a link opens hides the page behind it.
  await screen.findByRole("tab", { name: new RegExp(`^${word("devices.seen.tab")}`), hidden: true })
  return calls
}

const seenRows = () =>
  within(screen.getByRole("table", { name: word("devices.seen.tab") }))
    .getAllByRole("row")
    .slice(1)
    .map((row) => [...row.children].slice(0, 2).map((cell) => cell.textContent))
const nameButtons = () => screen.getAllByRole("button", { name: new RegExp(`^${word("devices.seen.name")}`) })

test("the tab lists each address that asked and has no name, with its queries", async () => {
  const calls = await mount({ tab: "seen" })
  await waitFor(() =>
    assert.deepEqual(seenRows(), [
      ["192.0.2.30", "1,240"],
      ["192.0.2.31", "12"],
    ]),
  )
  assert.equal(screen.getByRole("tab", { selected: true }).textContent, `${word("devices.seen.tab")}2`)
  const read = calls.find((call) => call.url.startsWith("/api/stats/top?"))
  assert.equal(new URL(String(read?.url), "http://node").searchParams.get("kind"), "clients")
  const link = screen.getByRole("link", { name: word("devices.queriesOf").replace("{{address}}", "192.0.2.30") })
  assert.equal(link.getAttribute("href"), "/queries/?range=7d&device=192.0.2.30")
})

test("Name this device opens the form with the address, and the next address can follow", async () => {
  const user = userEvent.setup()
  await mount({ tab: "seen" })
  await waitFor(() => assert.equal(nameButtons().length, 2))
  await user.click(nameButtons()[0] as HTMLElement)
  const form = await screen.findByRole("dialog", { name: word("devices.seen.name") })
  const addresses = within(form).getByRole("textbox", { name: word("devices.form.addresses") }) as HTMLTextAreaElement
  assert.equal(addresses.value, "192.0.2.30")
  await user.type(within(form).getByRole("textbox", { name: word("devices.form.name") }), "tv")
  await user.click(within(form).getByRole("button", { name: word("settings.table.done") }))
  await waitFor(() => assert.deepEqual(seenRows(), [["192.0.2.31", "12"]]))
  // The user stays in the tab, and the button of the next address takes the focus.
  assert.equal(screen.getByRole("tab", { selected: true }).textContent, `${word("devices.seen.tab")}1`)
  await waitFor(() => assert.equal(document.activeElement === nameButtons()[0], true))
  assert.equal(screen.getByRole("button", { name: word("settings.review") }) !== null, true)
})

test("a viewer sees the addresses and cannot name one", async () => {
  session.role = "viewer"
  await mount({ tab: "seen" })
  await waitFor(() => assert.equal(seenRows().length, 2))
  assert.equal(screen.queryAllByRole("button", { name: new RegExp(`^${word("devices.seen.name")}`) }).length, 0)
})

test("with a name for each address, the tab says so", async () => {
  await mount({ tab: "seen" }, [LAPTOP], RANKS.slice(0, 1))
  await screen.findByText(word("devices.seen.none"))
})

test("a link of the query log opens the form with its address, and leaves the address of the page", async () => {
  await mount({ add: "192.0.2.31" })
  const form = await screen.findByRole("dialog", { name: word("devices.seen.name") })
  const addresses = within(form).getByRole("textbox", { name: word("devices.form.addresses") }) as HTMLTextAreaElement
  assert.equal(addresses.value, "192.0.2.31")
  await waitFor(() => assert.deepEqual(address.get(), {}))
})

test("a link with an address that has a name, or for a viewer, opens no form", async () => {
  await mount({ add: "192.0.2.10" })
  await waitFor(() => assert.deepEqual(address.get(), {}))
  assert.equal(screen.queryByRole("dialog") === null, true)
  session.role = "viewer"
  await mount({ add: "192.0.2.31" })
  await waitFor(() => assert.deepEqual(address.get(), {}))
  assert.equal(screen.queryByRole("dialog") === null, true)
})

test("a file with no device points at the addresses that asked", async () => {
  const user = userEvent.setup()
  await mount({}, [])
  await user.click(await screen.findByRole("button", { name: word("devices.seen.show") }))
  await waitFor(() => assert.equal(seenRows().length, 3))
})
