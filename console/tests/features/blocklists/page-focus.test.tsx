// The focus of the Blocklists page of features/blocklists/page.tsx, rendered: after an add, an edit,
// a removal and its question, after "Undo", and after the delete of an uploaded list and its
// review, the focus lands where docs/03-filter/02-blocklists.md says. The
// page finds its rows through useFocusTarget (UI-9), and the form and the question come from
// useEntryDialog (UI-2). The conflict line is the ConflictLine of the core. The server is a stub
// of fetch.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import type { ReactNode } from "react"
import { test, vi } from "vitest"

import { Blocklists } from "@/features/blocklists/page"
import { makeQueryClient } from "@/lib/api/query-client"
import type { Entry } from "@/lib/drafts/list-changes"

import { type Call, json, problem, serverTag, stubFetch } from "../../helpers.ts"

// The query string of the address. navigate() moves it after the click, in a task of its own.
const address = vi.hoisted(() => {
  let search: Record<string, string> = {}
  const listeners = new Set<() => void>()
  return {
    get: () => search,
    reset: () => {
      search = {}
    },
    subscribe: (listener: () => void) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    move: (next: Record<string, string>) =>
      setTimeout(() => {
        search = next
        for (const listener of listeners) listener()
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
    useSearch: (options?: { select?: (search: Record<string, string>) => unknown }) => {
      const search = useSyncExternalStore(address.subscribe, address.get)
      return options?.select ? options.select(search) : search
    },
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

// blocking.toml as the server holds it, with the tag of its revision. GET /api/blocking gives its
// sources, and the DELETE of the file of an uploaded list removes its source in a new revision.
// The other reads give no list and no device, and the rest is 404. After a DELETE, each read of
// blocking.toml waits for `release`, so a test sees the page before the read that drops the row.
function serve(start: readonly Entry[]) {
  const server = { source: [...start], revision: 3 }
  const answer = (call: Call | undefined): Response => {
    const method = call?.init.method
    const url = call?.url ?? ""
    if (method === "GET" && url === "/api/blocking") {
      const body = { source: server.source, block: [], allow: [], regex: [] }
      return json(body, 200, { etag: serverTag(server.revision) })
    }
    if (method === "GET" && url === "/api/blocking/sources") return json([])
    if (method === "GET" && url === "/api/clients") return json({ clients: [], file: {}, groups: [] })
    const deleted = method === "DELETE" ? /^\/api\/blocking\/sources\/([^/]+)\/list$/.exec(url) : null
    if (deleted) {
      server.source = server.source.filter((source) => source.id !== deleted[1])
      server.revision += 1
      return json({ revision: server.revision })
    }
    return problem(404, { type: "about:blank", title: "Not Found" })
  }
  const net = stubFetch(() => answer(net.calls.at(-1)))
  let open: () => void = () => undefined
  let held: Promise<void> | null = null
  const send = async (input: RequestInfo | URL) => {
    const request = input as Request
    const read = request.method === "GET" && new URL(request.url).pathname === "/api/blocking"
    const gate = read ? held : null
    const response = await net.send(input)
    if (request.method === "DELETE") held = new Promise((resolve) => (open = resolve))
    await gate
    return response
  }
  vi.stubGlobal("fetch", send)
  return { calls: net.calls, release: () => open() }
}

const focused = () => document.activeElement?.getAttribute("aria-label") ?? document.activeElement?.textContent

// Remove of the menu of a row, then the button of the question, or Cancel.
async function removeRow(user: ReturnType<typeof userEvent.setup>, menu: string, answer: "Remove" | "Cancel") {
  await user.click(await screen.findByRole("button", { name: menu }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  const question = await screen.findByRole("alertdialog")
  await user.click(within(question).getByRole("button", { name: answer }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true, "the question closed"))
}

// Two lists at a web address, and ours, an uploaded list.
const SOURCES = [
  { id: "ads", url: "https://lists.example/ads.txt" },
  { id: "trackers", url: "https://lists.example/trackers.txt" },
  { id: "ours", path: "blocklists/ours.txt" },
]

// The form of a list: `fill` types in its fields by label, then "Done". The drawer then closes.
async function fillForm(user: ReturnType<typeof userEvent.setup>, fill: Record<string, string>) {
  const form = await screen.findByRole("dialog")
  for (const [label, text] of Object.entries(fill)) {
    const field = within(form).getByRole("textbox", { name: label })
    await user.clear(field)
    await user.type(field, text)
  }
  await user.click(within(form).getByRole("button", { name: "Done" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer closed"))
}

// "Delete" of the menu of ours, then the review of the delete.
async function openDelete(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole("button", { name: "Actions of ours" }))
  await user.click(await screen.findByRole("menuitem", { name: "Delete" }))
  return screen.findByRole("dialog")
}

function mount() {
  address.reset()
  const net = serve(SOURCES)
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <Blocklists />
    </QueryClientProvider>,
  )
  return net
}

test("after a removal the Undo of the row takes the focus, and after Undo its menu", async () => {
  const user = userEvent.setup()
  mount()
  await removeRow(user, "Actions of trackers", "Remove")
  await waitFor(() => assert.equal(focused(), "Undo"))
  await user.click(screen.getByRole("button", { name: "Undo" }))
  assert.equal(focused(), "Actions of trackers")
})

test("a question that closes with no removal gives the focus back to the menu of its row", async () => {
  const user = userEvent.setup()
  mount()
  await removeRow(user, "Actions of ads", "Cancel")
  await waitFor(() => assert.equal(focused(), "Actions of ads"))
})

test("after an add the focus goes back to Add a list", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(await screen.findByRole("button", { name: "Add a list" }))
  await fillForm(user, { Name: "fixes", "Web address": "https://lists.example/fixes.txt" })
  await screen.findByRole("button", { name: "Actions of fixes" })
  await waitFor(() => assert.equal(focused(), "Add a list"))
})

test("after an edit the focus goes back to the menu of its row", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(await screen.findByRole("button", { name: "Actions of ads" }))
  await user.click(await screen.findByRole("menuitem", { name: "Edit" }))
  await fillForm(user, { "Web address": "https://lists.example/ads-2.txt" })
  await waitFor(() => assert.equal(focused(), "Actions of ads"))
})

test("a delete gives the focus to Add a list, also while its row still shows", async () => {
  const user = userEvent.setup()
  const { calls, release } = mount()
  const review = await openDelete(user)
  const button = within(review).getByRole("button", { name: "Delete list and file" })
  assert.equal(button.classList.contains("text-destructive"), true, "the button of the delete is destructive")
  await user.click(button)
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the review closed"))
  // The read that drops the row waits, so the menu of ours is still there, and the focus does not
  // go to it.
  assert.equal(screen.queryByRole("button", { name: "Actions of ours" }) !== null, true, "the row still shows")
  await waitFor(() => assert.equal(focused(), "Add a list"))
  release()
  await waitFor(() => assert.equal(screen.queryByRole("button", { name: "Actions of ours" }) === null, true))
  assert.equal(focused(), "Add a list")
  assert.equal(calls.filter((call) => call.init.method === "DELETE").length, 1)
})

test("a review of Delete that closes with no delete gives the focus back to the menu of its row", async () => {
  const user = userEvent.setup()
  mount()
  const review = await openDelete(user)
  await user.click(within(review).getByRole("button", { name: "Back" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the review closed"))
  await waitFor(() => assert.equal(focused(), "Actions of ours"))
})
