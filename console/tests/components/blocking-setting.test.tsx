// The top bar while the setting enabled = false of blocking.toml turns blocking off, rendered
// (docs/07-parity/03-blocklists.md, "The setting Blocking and the top bar"). The state of blocking
// is a stand-in of useBlocking, and the toasts are a stand-in of lib/feedback/toast.ts, as their
// kind and their words. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { useRef } from "react"
import { beforeEach, test, vi } from "vitest"

import { SwitchSettingOff } from "@/components/shell/blocking-setting"
import { BlockingSwitch } from "@/components/shell/blocking-switch"
import { TooltipProvider } from "@/components/ui/tooltip"
import { RiShieldCrossLine, RiShieldLine } from "@remixicon/react"
import type { BlockingChange, BlockingState } from "@/lib/api/blocking"
import type { Switch } from "@/lib/blocking/switch"

vi.mock("@/components/nav/link", () => import("../page-mocks.tsx"))
vi.mock("@/contexts/session", () => ({ useSession: () => ({ identity: { name: "ada", role: "admin" } }) }))

const toasts = vi.hoisted(() => [] as [string, string][])
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  info: (message: string) => toasts.push(["info", message]),
  saved: (message: string) => toasts.push(["saved", message]),
}))

// The state that the stand-in of useBlocking gives, and the answer of a change.
const blocking = vi.hoisted(() => ({
  current: null as unknown,
  answer: null as unknown,
  changes: [] as unknown[],
}))
vi.mock("@/contexts/blocking", () => ({
  useBlocking: () => ({
    current: blocking.current,
    problem: null,
    answeredAt: 0,
    readNow: () => undefined,
    change: (next: unknown) => {
      blocking.changes.push(next)
      return Promise.resolve({ ok: true, data: blocking.answer })
    },
  }),
}))

beforeEach(() => {
  toasts.length = 0
  blocking.changes.length = 0
})

type Shown = Extract<Switch, { kind: "setting-off" }>
const UNTIL_ON: Shown = { kind: "setting-off", inner: { kind: "off", until: null } }
const SWITCH_ON: Shown = { kind: "setting-off", inner: { kind: "on" } }

// SwitchSettingOff with its own ref of the trigger, as BlockingSwitch gives it.
function Setting(props: { shown: Shown; writer: boolean; busy?: boolean; onChange?: (c: BlockingChange) => void }) {
  const trigger = useRef<HTMLButtonElement>(null)
  return (
    <SwitchSettingOff
      shown={props.shown}
      stale={null}
      writer={props.writer}
      busy={props.busy ?? false}
      trigger={trigger}
      onChange={(change) => {
        props.onChange?.(change)
        return Promise.resolve(true)
      }}
    />
  )
}

const trigger = () => screen.getByRole("button", { name: /^Blocking off/ })

// "Blocking off" is in ochre, as the shield, and "Set in blocking.toml" is small gray text.
test("both words of the bar have their colors, and are only for screen readers under 640 px", () => {
  render(<Setting shown={SWITCH_ON} writer />)
  const looks = ["Blocking off", "Set in blocking.toml"].map((words) => {
    const names = screen.getByText(words).classList
    return ["text-ochre", "text-muted-foreground", "text-xs", "max-sm:sr-only"].filter((name) => names.contains(name))
  })
  assert.deepEqual(looks, [
    ["text-ochre", "max-sm:sr-only"],
    ["text-muted-foreground", "text-xs", "max-sm:sr-only"],
  ])
})

test("the popover fits a screen of 360 px, and scrolls inside where it is taller than the screen", async () => {
  const user = userEvent.setup()
  render(<Setting shown={SWITCH_ON} writer />)
  await user.click(trigger())
  const popover = await screen.findByRole("dialog", { name: "blocking.toml turns blocking off" })
  for (const name of ["w-80", "max-w-(--available-width)", "max-h-(--available-height)", "overflow-y-auto"]) {
    assert.equal(popover.classList.contains(name), true, name)
  }
})

test("Open the setting links to the setting enabled of the Blocking page", async () => {
  const user = userEvent.setup()
  render(<Setting shown={SWITCH_ON} writer />)
  await user.click(trigger())
  const link = await screen.findByRole("link", { name: "Open the setting" })
  assert.equal(link.getAttribute("href"), "/settings/blocking/?setting=enabled")
})

// "Open the setting" moves to the settings form, which gives the focus to the field. So the close
// of the popover does not give it back to the trigger, and the next open clears the mark.
test("after Open the setting, the popover gives no focus back to its trigger, and after Escape it does", async () => {
  const user = userEvent.setup()
  render(<Setting shown={SWITCH_ON} writer />)
  await user.click(trigger())
  await user.click(await screen.findByRole("link", { name: "Open the setting" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the popover is open"))
  assert.equal(document.activeElement === trigger(), false, "the focus went back to the trigger")
  await user.click(trigger())
  await screen.findByRole("dialog", { name: "blocking.toml turns blocking off" })
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(document.activeElement === trigger(), true, "the focus is not on the trigger"))
})

test("only a writer with the switch off too gets Turn the switch on, which waits while busy", async () => {
  const user = userEvent.setup()
  const cases: [string, Shown, boolean, boolean, string | null][] = [
    ["a viewer", UNTIL_ON, false, false, null],
    ["a writer with the switch on", SWITCH_ON, true, false, null],
    ["a writer with the switch off", UNTIL_ON, true, false, "enabled"],
    ["a writer while a change runs", UNTIL_ON, true, true, "disabled"],
  ]
  for (const [who, shown, writer, busy, button] of cases) {
    const view = render(<Setting shown={shown} writer={writer} busy={busy} />)
    await user.click(trigger())
    await screen.findByRole("dialog", { name: "blocking.toml turns blocking off" })
    const turnOn = screen.queryByRole("button", { name: "Turn the switch on" })
    const state = turnOn === null ? null : turnOn.hasAttribute("disabled") ? "disabled" : "enabled"
    assert.equal(state, button, who)
    view.unmount()
  }
})

const SETTING_OFF: BlockingState = { enabled: false, in_force: "off", state: "on" }

// The switch moves the focus to the button of the setting after a change. The close of the popover
// gives the focus there too, so this test holds where the focus ends, not which of the two moved it.
test("Turn the switch on sends on, shows the info toast of the answer, and the focus ends on the button of the setting", async () => {
  const user = userEvent.setup()
  blocking.current = UNTIL_ON
  blocking.answer = SETTING_OFF
  render(
    <TooltipProvider>
      <BlockingSwitch />
    </TooltipProvider>,
  )
  await user.click(trigger())
  await user.click(await screen.findByRole("button", { name: "Turn the switch on" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the popover is open"))
  assert.deepEqual(blocking.changes, [{ kind: "on" }])
  assert.deepEqual(toasts, [["info", "The switch is on. blocking.toml still turns blocking off."]])
  await waitFor(() => assert.equal(document.activeElement === trigger(), true, "the focus is not on the button"))
})

// Under 640 px the switch hides its words, so "on" and every other state differ in the icon, not
// in the color alone (03-design-system.md, "Color"). The setting off draws the shield with a cross
// too. The path of an icon is its shape, as text.
test("the switch draws the shield in pine for on, and the shield with a cross in ochre for off and for the setting off", () => {
  const pathOf = (Icon: typeof RiShieldLine) => {
    const view = render(<Icon />)
    const d = view.container.querySelector("path")?.getAttribute("d")
    view.unmount()
    return d
  }
  const shapes = { on: pathOf(RiShieldLine), cross: pathOf(RiShieldCrossLine) }
  const looks: string[] = []
  for (const current of [{ kind: "on" }, { kind: "off", until: null }, UNTIL_ON]) {
    blocking.current = current
    const view = render(
      <TooltipProvider>
        <BlockingSwitch />
      </TooltipProvider>,
    )
    const icon = view.container.querySelector("svg")
    const shape = icon?.querySelector("path")?.getAttribute("d")
    const color = ["text-pine", "text-ochre"].find((name) => icon?.classList.contains(name))
    const word = view.container.querySelector(".max-sm\\:sr-only")?.textContent
    looks.push(`${shape === shapes.on ? "shield" : shape === shapes.cross ? "cross" : "other"} ${color} ${word}`)
    view.unmount()
  }
  assert.deepEqual(looks, [
    "shield text-pine Blocking on",
    "cross text-ochre Blocking off",
    "cross text-ochre Blocking off",
  ])
})
