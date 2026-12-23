// useFocusTarget of hooks/use-focus-target.ts: the rows give their elements through a ref, and a
// target moves the focus in the render that draws its row, once the page is at its place.
import assert from "node:assert/strict"

import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { useState } from "react"
import { test } from "vitest"

import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { type FocusTarget, MENU, UNDO, useFocusTarget } from "@/hooks/use-focus-target"

// Each assert compares a text, never an element. A failed assert prints its values, and an
// element of happy-dom is too large to print.
const focused = () => document.activeElement?.getAttribute("aria-label") ?? document.activeElement?.textContent

type RowProps = { name: string; removed: boolean; focus: FocusTarget; onUndo: () => void }

// A row with an "Undo" while it is removed, and else a menu button, as the list pages draw them.
function Row({ name, removed, focus, onUndo }: RowProps) {
  return (
    <li ref={focus.rowRef(name)}>
      {name}
      {removed ? (
        <button type="button" data-focus="undo" onClick={onUndo}>
          {`Undo ${name}`}
        </button>
      ) : (
        <button type="button" data-focus="menu" aria-label={`Actions of ${name}`} />
      )}
    </li>
  )
}

test("after Undo, the menu button that the same render draws takes the focus", async () => {
  const user = userEvent.setup()
  // A key with quotes and brackets goes into no selector, so it needs no escape.
  const names = ["laptop", 'tv"] [x']
  function Page() {
    const focus = useFocusTarget()
    const [removed, setRemoved] = useState(new Set(names))
    return (
      <ul>
        {names.map((name) => (
          <Row
            key={name}
            name={name}
            focus={focus}
            removed={removed.has(name)}
            onUndo={() => {
              setRemoved((old) => new Set([...old].filter((each) => each !== name)))
              focus.focusLater({ key: name, controls: [MENU] })
            }}
          />
        ))}
      </ul>
    )
  }
  render(<Page />)
  await user.click(screen.getByRole("button", { name: 'Undo tv"] [x' }))
  assert.equal(focused(), 'Actions of tv"] [x')
  await user.click(screen.getByRole("button", { name: "Undo laptop" }))
  assert.equal(focused(), "Actions of laptop")
})

test("control finds the first control of a row that shows, and nothing of a row that went", async () => {
  const user = userEvent.setup()
  let found: (string | null | undefined)[] = []
  function Page() {
    const focus = useFocusTarget()
    const [shown, setShown] = useState(true)
    const check = () => {
      found = [
        focus.control("laptop", [UNDO, MENU])?.getAttribute("aria-label"),
        focus.control("laptop")?.tagName,
        focus.control("phone", [MENU])?.tagName ?? null,
      ]
    }
    return (
      <>
        <ul>{shown ? <Row name="laptop" removed={false} focus={focus} onUndo={() => undefined} /> : null}</ul>
        <button type="button" onClick={check}>
          Check
        </button>
        <button type="button" onClick={() => setShown(false)}>
          Hide
        </button>
      </>
    )
  }
  render(<Page />)
  await user.click(screen.getByRole("button", { name: "Check" }))
  assert.deepEqual(found, ["Actions of laptop", "LI", null])
  await user.click(screen.getByRole("button", { name: "Hide" }))
  await user.click(screen.getByRole("button", { name: "Check" }))
  assert.deepEqual(found, [undefined, undefined, null])
})

// A page whose address moves in a render after the click, as a navigation of the router does.
// "Show tv" asks for the row of tv on the tab Groups, and "Arrive" moves the page there.
function Moving({ second }: { second?: (focus: FocusTarget) => void }) {
  const [tab, setTab] = useState("devices")
  const focus = useFocusTarget(tab)
  return (
    <>
      <button
        type="button"
        onClick={() => {
          focus.focusLater({ key: "tv", controls: [MENU], at: "groups" })
          second?.(focus)
        }}
      >
        Show tv
      </button>
      <button type="button" onClick={() => setTab("groups")}>
        Arrive
      </button>
      <input ref={focus.rowRef("field")} aria-label="Find a device" />
      {tab === "groups" ? (
        <ul>
          <Row name="tv" removed={false} focus={focus} onUndo={() => undefined} />
        </ul>
      ) : null}
    </>
  )
}

test("a target waits for its place, then its row takes the focus", async () => {
  const user = userEvent.setup()
  render(<Moving />)
  await user.click(screen.getByRole("button", { name: "Show tv" }))
  assert.equal(focused(), "Show tv", "the page is not at the tab of the row yet")
  // A click moves the focus to the button, and the render of the move gives it to the row.
  await user.click(screen.getByRole("button", { name: "Arrive" }))
  assert.equal(focused(), "Actions of tv")
})

test("at its place, a row with no control or no row gives the focus to orElse", async () => {
  const user = userEvent.setup()
  function Page() {
    const focus = useFocusTarget("here")
    return (
      <>
        <div ref={focus.rowRef("empty")}>A row with no control</div>
        <p tabIndex={-1}>The table</p>
        {["empty", "gone"].map((key) => (
          <button
            key={key}
            type="button"
            onClick={() => focus.focusLater({ key, controls: [MENU], orElse: () => screen.getByText("The table") })}
          >
            {`Show ${key}`}
          </button>
        ))}
      </>
    )
  }
  render(<Page />)
  await user.click(screen.getByRole("button", { name: "Show empty" }))
  assert.equal(focused(), "The table")
  await user.click(screen.getByRole("button", { name: "Show gone" }))
  assert.equal(focused(), "The table")
})

test("with no controls the row itself takes the focus", async () => {
  const user = userEvent.setup()
  function Page() {
    const focus = useFocusTarget()
    return (
      <>
        <div ref={focus.rowRef("table")} tabIndex={-1} aria-label="Devices" />
        <button type="button" onClick={() => focus.focusLater({ key: "table" })}>
          Next page
        </button>
      </>
    )
  }
  render(<Page />)
  await user.click(screen.getByRole("button", { name: "Next page" }))
  assert.equal(focused(), "Devices")
})

test("a newer target ends a waiting one, so its row takes no focus when it comes", async () => {
  const user = userEvent.setup()
  render(<Moving second={(focus) => focus.focusLater({ key: "field" })} />)
  await user.click(screen.getByRole("button", { name: "Show tv" }))
  assert.equal(focused(), "Find a device")
  await user.click(screen.getByRole("button", { name: "Arrive" }))
  await screen.findByRole("button", { name: "Actions of tv" })
  assert.equal(focused(), "Arrive")
})

test("a move to a third place ends a waiting target, also where its row shows there", async () => {
  const user = userEvent.setup()
  function Page() {
    const [tab, setTab] = useState("devices")
    const focus = useFocusTarget(tab)
    return (
      <>
        <button type="button" onClick={() => focus.focusLater({ key: "tv", controls: [MENU], at: "groups" })}>
          Show tv
        </button>
        <button type="button" onClick={() => setTab("search")}>
          Search
        </button>
        <button type="button" onClick={() => setTab("groups")}>
          Arrive
        </button>
        {tab === "devices" ? null : (
          <ul>
            <Row name="tv" removed={false} focus={focus} onUndo={() => undefined} />
          </ul>
        )}
      </>
    )
  }
  render(<Page />)
  await user.click(screen.getByRole("button", { name: "Show tv" }))
  await user.click(screen.getByRole("button", { name: "Search" }))
  await screen.findByRole("button", { name: "Actions of tv" })
  assert.equal(focused(), "Search", "the row shows at a place that is not the place of the target")
  await user.click(screen.getByRole("button", { name: "Arrive" }))
  assert.equal(focused(), "Arrive", "the target ended at the third place")
})

// The tab panels of components/ui/tabs.tsx, as the devices page draws them: the old panel stays
// drawn until it has gone, so each panel gives its element under a key of its own.
test("the fallback finds the panel of the new tab after the old panel went", async () => {
  const user = userEvent.setup()
  function Page() {
    const [tab, setTab] = useState("devices")
    const focus = useFocusTarget(tab)
    const show = () => {
      setTab("groups")
      focus.focusLater({
        key: "kids",
        controls: [MENU],
        at: "groups",
        orElse: () => focus.control("panel-groups"),
      })
    }
    return (
      <Tabs value={tab} onValueChange={(value) => setTab(String(value))}>
        <TabsList aria-label="Tabs">
          <TabsTrigger value="devices">Devices</TabsTrigger>
          <TabsTrigger value="groups">Groups</TabsTrigger>
        </TabsList>
        <TabsContent ref={focus.rowRef("panel-devices")} value="devices" tabIndex={-1} aria-label="Devices panel">
          <button type="button" onClick={show}>
            Show kids
          </button>
        </TabsContent>
        <TabsContent ref={focus.rowRef("panel-groups")} value="groups" tabIndex={-1} aria-label="Groups panel">
          {/* The row of kids has no control, such as a removed group that cannot come back. */}
          <div ref={focus.rowRef("kids")}>kids</div>
        </TabsContent>
      </Tabs>
    )
  }
  render(<Page />)
  await user.click(screen.getByRole("button", { name: "Show kids" }))
  await waitFor(() => assert.equal(screen.queryByRole("button", { name: "Show kids" }) === null, true))
  assert.equal(focused(), "Groups panel")
})
