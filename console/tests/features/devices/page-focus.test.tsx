// The focus of the devices page of features/devices/page.tsx, rendered: after an add, an edit, a
// removal and its question, after "Undo", and after a move to another page, the focus lands where
// docs/03-filter/03-devices.md says. An open menu of a row of the devices table and of the groups
// table stays open while the page renders again. The page finds its rows through useFocusTarget (UI-9), and
// the conflict line is the ConflictLine of the core (UI-2). The address of the router is a store
// that moves in a later task, as a navigation does. The server is a stub of fetch.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { act, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import type { ReactNode } from "react"
import { test, vi } from "vitest"

import { Devices } from "@/features/devices/page"
import { makeQueryClient } from "@/lib/api/query-client"

import { json, problem, serverTag, stubFetch } from "../../helpers.ts"

// The query string of the address. navigate() moves it after the click, in a task of its own.
// While a test holds it, a move waits for release().
const address = vi.hoisted(() => {
  let search: Record<string, string> = {}
  let held: Record<string, string> | null = null
  let holding = false
  const listeners = new Set<() => void>()
  const set = (next: Record<string, string>) => {
    search = next
    for (const listener of listeners) listener()
  }
  return {
    get: () => search,
    reset: () => {
      search = {}
      holding = false
      held = null
    },
    hold: () => {
      holding = true
    },
    release: () => {
      holding = false
      if (held !== null) set(held)
      held = null
    },
    subscribe: (listener: () => void) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    move: (next: Record<string, string>) =>
      setTimeout(() => {
        if (holding) held = next
        else set(next)
      }, 0),
  }
})

vi.mock("@tanstack/react-router", async (original) => {
  const { useSyncExternalStore } = await import("react")
  return {
    ...(await original<typeof import("@tanstack/react-router")>()),
    useNavigate: () => (options: { search?: Record<string, string> }) => {
      address.move(options.search ?? {})
      return Promise.resolve()
    },
    useSearch: () => useSyncExternalStore(address.subscribe, address.get),
  }
})
vi.mock("@/components/nav/link", () => ({
  NavLink: ({ children, to, className }: { children: ReactNode; to: string; className?: string }) => (
    <a href={to} className={className}>
      {children}
    </a>
  ),
}))
vi.mock("@/contexts/session", () => ({ useSession: () => ({ identity: { name: "admin", role: "admin" } }) }))
vi.mock("@/contexts/unsaved", () => ({ useUnsaved: () => undefined }))

const DEFAULT = { name: "default", sources: "all", resolved_sources: [], blocking: true, blocks: 0, allows: 0 }
const KIDS = { ...DEFAULT, name: "kids" }

// clients.toml with `count` devices, device-1 to device-N at 192.0.2.1 to 192.0.2.N, the group
// kids that no device is in, and the tag of revision 3.
function serve(count: number) {
  const client = Array.from({ length: count }, (_, index) => ({
    name: `device-${index + 1}`,
    addresses: [`192.0.2.${index + 1}`],
  }))
  const net = stubFetch(() => {
    const call = net.calls.at(-1)
    if (call?.init.method === "GET" && call.url === "/api/clients") {
      const file = { client, group: [{ name: "kids" }] }
      return json({ clients: [], file, groups: [DEFAULT, KIDS] }, 200, { etag: serverTag(3) })
    }
    return problem(404, { type: "about:blank", title: "Not Found" })
  })
  vi.stubGlobal("fetch", net.send)
}

function mount(count: number) {
  address.reset()
  serve(count)
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <Devices />
    </QueryClientProvider>,
  )
}

const focused = () => document.activeElement?.getAttribute("aria-label") ?? document.activeElement?.textContent

// The form of a device or a group: a new name in the field "Name", an address where the form
// has none, then "Done". The drawer then closes.
async function fillName(user: ReturnType<typeof userEvent.setup>, name: string, address?: string) {
  const form = await screen.findByRole("dialog")
  const field = within(form).getByRole("textbox", { name: "Name" })
  await user.clear(field)
  await user.type(field, name)
  if (address !== undefined) await user.type(within(form).getByRole("textbox", { name: "Addresses" }), address)
  await user.click(within(form).getByRole("button", { name: "Done" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer closed"))
}

// The tab "Groups", once the address holds it.
async function openGroups(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole("tab", { name: /^Groups/ }))
  await screen.findByRole("button", { name: "Actions of kids" })
}

test("after a removal the Undo of the row takes the focus, and after Undo its menu", async () => {
  const user = userEvent.setup()
  mount(2)
  await user.click(await screen.findByRole("button", { name: "Actions of device-2" }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  const question = await screen.findByRole("alertdialog")
  await user.click(within(question).getByRole("button", { name: "Remove" }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true, "the question closed"))
  await waitFor(() => assert.equal(focused(), "Undo"))
  await user.click(screen.getByRole("button", { name: "Undo" }))
  assert.equal(focused(), "Actions of device-2")
})

test("a question that closes with no removal gives the focus back to the menu of its row", async () => {
  const user = userEvent.setup()
  mount(2)
  await user.click(await screen.findByRole("button", { name: "Actions of device-1" }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  const question = await screen.findByRole("alertdialog")
  await user.click(within(question).getByRole("button", { name: "Cancel" }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true, "the question closed"))
  await waitFor(() => assert.equal(focused(), "Actions of device-1"))
})

test("a move to the next page gives the focus to the table once the address moved", async () => {
  const user = userEvent.setup()
  mount(60)
  await screen.findByRole("button", { name: "Actions of device-1" })
  address.hold()
  await user.click(screen.getByRole("button", { name: "Next" }))
  assert.equal(focused(), "Next", "the address has not moved yet")
  act(() => address.release())
  await screen.findByRole("button", { name: "Actions of device-51" })
  assert.equal(focused(), "Devices")
  assert.equal(document.activeElement?.getAttribute("role"), "region")
})

test("a new device opens the page that holds it, and its menu takes the focus", async () => {
  const user = userEvent.setup()
  mount(60)
  await screen.findByRole("button", { name: "Actions of device-1" })
  await user.click(screen.getByRole("button", { name: "Add a device" }))
  await fillName(user, "printer", "192.0.2.200")
  // The new device is the 61st, at the end of the list, so it shows on the second page.
  await waitFor(() => assert.equal(focused(), "Actions of printer"))
  assert.equal(screen.queryByRole("button", { name: "Actions of device-1" }) === null, true, "the first page is gone")
})

test("an edit of a device gives the focus back to the menu of its row", async () => {
  const user = userEvent.setup()
  mount(2)
  await user.click(await screen.findByRole("button", { name: "Actions of device-2" }))
  await user.click(await screen.findByRole("menuitem", { name: "Edit" }))
  await fillName(user, "laptop")
  await waitFor(() => assert.equal(focused(), "Actions of laptop"))
})

test("an open menu of a row stays open while the page renders again", async () => {
  const user = userEvent.setup()
  mount(2)
  await user.click(await screen.findByRole("button", { name: "Actions of device-1" }))
  await screen.findByRole("menuitem", { name: "Edit" })
  // A new address with the same view renders the page again, as a move of the router does.
  await act(async () => {
    address.move({})
    await new Promise((resolve) => setTimeout(resolve, 0))
  })
  assert.equal(screen.queryByRole("menuitem", { name: "Edit" }) !== null, true, "the menu is still open")
  await user.click(screen.getByRole("menuitem", { name: "Edit" }))
  await screen.findByRole("dialog", { name: "Edit device-1" })
})

// The search of the tab "Devices", then the edit of device-2 to the name laptop, which the
// search does not keep. `hidden` is a row that the search hides.
async function renameHidden(user: ReturnType<typeof userEvent.setup>, search: string, hidden: string) {
  await user.type(screen.getByRole("searchbox", { name: "Find a device by its name, an address or its group" }), search)
  await waitFor(() => assert.equal(screen.queryByRole("button", { name: `Actions of ${hidden}` }) === null, true))
  await user.click(await screen.findByRole("button", { name: "Actions of device-2" }))
  await user.click(await screen.findByRole("menuitem", { name: "Edit" }))
  await fillName(user, "laptop")
}

test("an edit that the search now hides gives the focus to the table", async () => {
  const user = userEvent.setup()
  mount(2)
  await screen.findByRole("button", { name: "Actions of device-2" })
  await renameHidden(user, "device-", "Every other device")
  await screen.findByRole("button", { name: "Actions of device-1" })
  await waitFor(() => assert.equal(document.activeElement?.getAttribute("role"), "region"))
  assert.equal(focused(), "Devices")
})

test("an edit that leaves the search no row gives the focus to the open tab", async () => {
  const user = userEvent.setup()
  mount(2)
  await screen.findByRole("button", { name: "Actions of device-2" })
  await renameHidden(user, "device-2", "device-1")
  await waitFor(() => assert.equal(document.activeElement?.getAttribute("role"), "tabpanel"))
  assert.equal(screen.queryByRole("region", { name: "Devices" }) === null, true, "no table is left")
})

test("an open menu of a group stays open while the page renders again", async () => {
  const user = userEvent.setup()
  mount(2)
  await openGroups(user)
  await user.click(screen.getByRole("button", { name: "Actions of kids" }))
  await screen.findByRole("menuitem", { name: "Edit" })
  await act(async () => {
    address.move({ tab: "groups" })
    await new Promise((resolve) => setTimeout(resolve, 0))
  })
  assert.equal(screen.queryByRole("menuitem", { name: "Edit" }) !== null, true, "the menu is still open")
})

test("an edit of a group gives the focus back to the menu of its row", async () => {
  const user = userEvent.setup()
  mount(2)
  await openGroups(user)
  await user.click(screen.getByRole("button", { name: "Actions of kids" }))
  await user.click(await screen.findByRole("menuitem", { name: "Edit" }))
  // The form of a group keeps its name, so the edit turns blocking off.
  const form = await screen.findByRole("dialog")
  await user.click(within(form).getByRole("switch", { name: "Block for this group" }))
  await user.click(within(form).getByRole("button", { name: "Done" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer closed"))
  await waitFor(() => assert.equal(focused(), "Actions of kids"))
})

test("after the removal of a group the Undo of its row takes the focus, and after Undo its menu", async () => {
  const user = userEvent.setup()
  mount(2)
  await openGroups(user)
  await user.click(screen.getByRole("button", { name: "Actions of kids" }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  const question = await screen.findByRole("alertdialog")
  await user.click(within(question).getByRole("button", { name: "Remove" }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true, "the question closed"))
  await waitFor(() => assert.equal(focused(), "Undo"))
  await user.click(screen.getByRole("button", { name: "Undo" }))
  assert.equal(focused(), "Actions of kids")
})
