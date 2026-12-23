// The focus of the Rules page of features/rules/page.tsx, rendered: after an add, an edit,
// a removal and its question, and after "Undo", the focus lands on the place that each test
// names. The page and its list find the rows through useFocusTarget, and the dialogs and
// the question come from useEntryDialog. The address of the router is a store that moves in
// a later task, as a navigation does. The server is a stub of fetch.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import type { ReactNode } from "react"
import { test, vi } from "vitest"

import { Rules } from "@/features/rules/page"
import { makeQueryClient } from "@/lib/api/query-client"

import { json, problem, serverTag, stubFetch } from "../../helpers.ts"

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

// The answers of the server: GET of `routes`, by path, with the tag of revision 3, and 404 else.
function serve(routes: Record<string, unknown>) {
  const net = stubFetch(() => {
    const call = net.calls.at(-1)
    const body = call?.init.method === "GET" ? routes[call.url] : undefined
    if (body !== undefined) return json(body, 200, { etag: serverTag(3) })
    return problem(404, { type: "about:blank", title: "Not Found" })
  })
  vi.stubGlobal("fetch", net.send)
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

// The dialog of a name: the text of the field "Name", then "Done". The drawer then closes.
async function fillName(user: ReturnType<typeof userEvent.setup>, name: string) {
  const form = await screen.findByRole("dialog")
  const field = within(form).getByRole("textbox", { name: "Name" })
  await user.clear(field)
  await user.type(field, name)
  await user.click(within(form).getByRole("button", { name: "Done" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer closed"))
}

function mount() {
  address.reset()
  // happy-dom lays out nothing, so each box has no height and the virtual list draws no row. The
  // box of the list gets the height of a screen, as in a browser.
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(600)
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(800)
  serve({ "/api/blocking": { block: [{ name: "ads.example" }, { name: "tracker.example" }], allow: [], regex: [] } })
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <Rules />
    </QueryClientProvider>,
  )
}

test("after a removal the Undo of the row takes the focus, and after Undo its menu", async () => {
  const user = userEvent.setup()
  mount()
  await removeRow(user, "Actions of tracker.example", "Remove")
  await waitFor(() => assert.equal(focused(), "Undo"))
  await user.click(screen.getByRole("button", { name: "Undo" }))
  assert.equal(focused(), "Actions of tracker.example")
})

test("a question that closes with no removal gives the focus back to the menu of its row", async () => {
  const user = userEvent.setup()
  mount()
  await removeRow(user, "Actions of ads.example", "Cancel")
  await waitFor(() => assert.equal(focused(), "Actions of ads.example"))
})

test("after an add the focus goes back to the button of the add", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(await screen.findByRole("button", { name: "Add a blocked name" }))
  await fillName(user, "clicks.example")
  await screen.findByRole("button", { name: "Actions of clicks.example" })
  await waitFor(() => assert.equal(focused(), "Add a blocked name"))
})

test("after an edit the focus goes back to the menu of its row", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(await screen.findByRole("button", { name: "Actions of ads.example" }))
  await user.click(await screen.findByRole("menuitem", { name: "Edit" }))
  await fillName(user, "ads.example.net")
  await waitFor(() => assert.equal(focused(), "Actions of ads.example.net"))
})

test("a click on a name opens its form, and the focus goes back to the name", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(await screen.findByRole("button", { name: "Edit ads.example" }))
  const form = await screen.findByRole("dialog")
  assert.equal((within(form).getByRole("textbox", { name: "Name" }) as HTMLInputElement).value, "ads.example")
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(focused(), "Edit ads.example"))
})

test("a click on the rest of a row opens the same form, and a click on its menu does not", async () => {
  const user = userEvent.setup()
  mount()
  const menu = await screen.findByRole("button", { name: "Actions of tracker.example" })
  await user.click(menu)
  await screen.findByRole("menuitem", { name: "Edit" })
  assert.equal(screen.queryByRole("dialog") === null, true)
  await user.keyboard("{Escape}")
  const row = menu.closest("li")
  assert.ok(row)
  await user.click(row)
  const form = await screen.findByRole("dialog")
  assert.equal((within(form).getByRole("textbox", { name: "Name" }) as HTMLInputElement).value, "tracker.example")
})
