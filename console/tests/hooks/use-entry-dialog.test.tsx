// useEntryDialog of hooks/use-entry-dialog.ts: the form of an entry of a list of the draft, its
// drawer while it slides out, and the question before a removal with its focus return (UI-2).
// The draft comes from the pure functions of lib/drafts/lists-draft.ts.
import assert from "node:assert/strict"

import { act, render, renderHook, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { DEVICE_LISTS } from "@/features/devices/view"
import { useEntryDialog } from "@/hooks/use-entry-dialog"
import { type FocusTarget, useFocusTarget } from "@/hooks/use-focus-target"
import { keyMaker } from "@/lib/drafts/list-changes"
import { initialLists, type ListsState, removeEntry, withListsRead } from "@/lib/drafts/lists-draft"

type Opened = { list: "client" | "group"; key: string }

// clients.toml with two devices, keyed d-1 and d-2, and one group, keyed d-3.
const READ = withListsRead(
  initialLists(DEVICE_LISTS, "clients"),
  { client: [{ name: "laptop" }, { name: "tv" }], group: [{ name: "kids" }] },
  '"r3"',
  keyMaker("d"),
).state

const NONE: FocusTarget = { rowRef: () => () => undefined, control: () => null, focusLater: () => undefined }

function mount(state: ListsState) {
  return renderHook(
    ({ state }) =>
      useEntryDialog<Opened, Opened["list"]>({
        state,
        focus: NONE,
        drawers: ["client", "group"],
        drawerOf: (form) => form.list,
      }),
    { initialProps: { state } },
  )
}

test("an open form gives its entry, and its drawer keeps it while it slides out", () => {
  const { result } = mount(READ)
  assert.equal(result.current.open, null)
  act(() => result.current.openForm({ list: "client", key: "d-2" }))
  assert.deepEqual(result.current.open, { list: "client", key: "d-2" })
  assert.deepEqual(result.current.editing?.entry, { name: "tv" })
  assert.deepEqual(result.current.shownIn("client")?.item, { list: "client", key: "d-2" })
  assert.equal(result.current.shownIn("group"), null, "the drawer of the groups stays shut")
  act(() => result.current.closeForm())
  assert.equal(result.current.open, null)
  assert.deepEqual(result.current.shownIn("client")?.item, { list: "client", key: "d-2" }, "kept while it slides")
})

test("each open counts, so an open during the slide starts a new form", () => {
  const { result } = mount(READ)
  act(() => result.current.openForm({ list: "group", key: "d-3" }))
  const first = result.current.shownIn("group")?.opens
  act(() => result.current.closeForm())
  act(() => result.current.openForm({ list: "group", key: "d-3" }))
  assert.equal(result.current.shownIn("group")?.opens, (first ?? 0) + 1)
})

test("a new form names no entry, and the form of an entry that goes away closes", () => {
  const { result, rerender } = mount(READ)
  act(() => result.current.openForm({ list: "client", key: "new" }))
  assert.deepEqual(result.current.open, { list: "client", key: "new" })
  // A function, so an assert of null does not narrow the type for the asserts after it.
  const editing = () => result.current.editing
  assert.equal(editing(), null)
  act(() => result.current.openForm({ list: "client", key: "d-1" }))
  assert.equal(editing()?.key, "d-1")
  // A pick of the list of a newer read can drop the entry. Here the entry of d-1 goes.
  const client = READ.lists.client
  assert.ok(client)
  const gone: ListsState = { ...READ, lists: { ...READ.lists, client: { ...client, list: client.list.slice(1) } } }
  rerender({ state: gone })
  assert.equal(result.current.open, null)
  assert.equal(editing(), null)
  // The entry that comes back opens no form: the form closed.
  rerender({ state: READ })
  assert.equal(result.current.open, null)
})

// A list of rows with their refs, the menu of each row and the "Undo" of a removed row, and the
// question, as a list page draws them.
function Page({ state }: { state: ListsState }) {
  const focus = useFocusTarget()
  const forms = useEntryDialog<Opened, Opened["list"]>({
    state,
    focus,
    drawers: ["client", "group"],
    drawerOf: (form) => form.list,
  })
  const rows = state.lists.client?.base ?? []
  const removed = (key: string) => !state.lists.client?.list.some((item) => item.key === key)
  return (
    <>
      <ul>
        {rows.map((row) => (
          <li key={row.key} ref={focus.rowRef(row.key)}>
            {removed(row.key) ? (
              <button type="button" data-focus="undo">{`Undo ${String(row.entry.name)}`}</button>
            ) : (
              <button
                type="button"
                data-focus="menu"
                onClick={() => forms.ask({ list: "client", key: row.key })}
              >{`Remove ${String(row.entry.name)}`}</button>
            )}
          </li>
        ))}
      </ul>
      <button type="button" onClick={() => forms.ask({ list: "client", key: "d-9" })}>
        Remove a gone row
      </button>
      <output aria-label="Question">{forms.removing?.key ?? "none"}</output>
      <button
        type="button"
        onClick={() => {
          const to = forms.askedFocus()
          forms.closeQuestion()
          if (to !== true) to.focus()
        }}
      >
        Close the question
      </button>
    </>
  )
}

const focused = () => document.activeElement?.textContent

test("the question gives the focus back to the Undo of its row, else to its menu, once", async () => {
  const user = userEvent.setup()
  const { rerender } = render(<Page state={READ} />)
  await user.click(screen.getByRole("button", { name: "Remove tv" }))
  assert.equal(screen.getByRole("status", { name: "Question" }).textContent, "d-2")
  // The removal lands while the question closes, so the row shows its "Undo".
  rerender(<Page state={removeEntry(READ, "client", "d-2")} />)
  await user.click(screen.getByRole("button", { name: "Close the question" }))
  assert.equal(screen.getByRole("status", { name: "Question" }).textContent, "none")
  assert.equal(focused(), "Undo tv")
  // A close with no removal gives the focus to the menu button.
  await user.click(screen.getByRole("button", { name: "Remove laptop" }))
  await user.click(screen.getByRole("button", { name: "Close the question" }))
  assert.equal(focused(), "Remove laptop")
  // The row is named once: a second close moves no focus.
  await user.click(screen.getByRole("button", { name: "Close the question" }))
  assert.equal(focused(), "Close the question")
  // A row that is not drawn moves no focus either.
  await user.click(screen.getByRole("button", { name: "Remove a gone row" }))
  await user.click(screen.getByRole("button", { name: "Close the question" }))
  assert.equal(focused(), "Close the question")
})
