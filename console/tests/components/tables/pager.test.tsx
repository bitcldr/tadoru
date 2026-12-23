// Pager of components/tables/pager.tsx, rendered: the choice of the size, the place of the page,
// the moves, and the look of a move that is off. The query log and the server log walk their pages
// with cursors and have "Back to newest". The devices and the records of a zone hold their list
// whole, so they give the place and have only "Previous" and "Next".
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import type { ComponentProps } from "react"
import { test, vi } from "vitest"

import { Pager } from "@/components/tables/pager"

type Props = Partial<ComponentProps<typeof Pager<number>>>

function mount(props: Props = {}) {
  render(
    <Pager
      words={{ label: "Pages of fruits", size: "Fruits per page" }}
      sizes={[10, 20, 50]}
      size={10}
      onSize={() => undefined}
      onNewer={null}
      onOlder={null}
      {...props}
    />,
  )
  return screen.getByRole("navigation", { name: "Pages of fruits" })
}

const names = (nav: HTMLElement) =>
  within(nav)
    .getAllByRole("button")
    .map((button) => button.textContent)

test("a list held whole shows its place beside the moves, and no button back to the first page", () => {
  const nav = mount({ place: "11–20 of 25", onNewer: () => undefined, onOlder: () => undefined })
  const place = within(nav).getByText("11–20 of 25")
  assert.equal(place.getAttribute("aria-live"), "polite")
  // The place and the moves share the group at the right, so they wrap as two groups.
  assert.equal(place.nextElementSibling?.contains(within(nav).getByRole("button", { name: "Previous" })), true)
  assert.deepEqual(names(nav), ["Previous", "Next"])
})

test("a list walked with cursors has its button back to the newest page, and no place", () => {
  const nav = mount({ byTime: true, onNewest: null, onNewer: null, onOlder: () => undefined })
  assert.deepEqual(names(nav), ["Back to newest", "Newer", "Older"])
  assert.equal(nav.querySelector("[aria-live]") === null, true)
})

test("Previous and Next call their moves, and a move that is off stays in the tab order, gray, and does nothing", async () => {
  const user = userEvent.setup()
  const next = vi.fn()
  const nav = mount({ place: "1–10 of 25", onOlder: next })
  const previous = within(nav).getByRole("button", { name: "Previous" })
  assert.equal(previous.getAttribute("aria-disabled"), "true")
  assert.equal(previous.hasAttribute("data-disabled"), true)
  assert.equal(previous.tabIndex, 0)
  assert.equal(previous.classList.contains("data-disabled:text-muted-foreground"), true)
  assert.equal(previous.classList.contains("data-disabled:pointer-events-none"), true)
  const button = within(nav).getByRole("button", { name: "Next" })
  assert.equal(button.getAttribute("aria-disabled"), "false")
  await user.click(button)
  assert.equal(next.mock.calls.length, 1)
})

test("a new size gives its number", async () => {
  const user = userEvent.setup()
  const onSize = vi.fn()
  const nav = mount({ onSize })
  await user.click(within(nav).getByRole("combobox", { name: "Fruits per page" }))
  await user.click(await screen.findByRole("option", { name: "50" }))
  assert.deepEqual(onSize.mock.calls, [[50]])
})
