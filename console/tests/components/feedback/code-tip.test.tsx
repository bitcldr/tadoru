// A code such as "TTL" or "AAAA" opens its plain description in a small popup
// (03-design-system.md, "Words"). Rendered: CodeTip of components/feedback/code-tip.tsx, the
// label of a phone cell that carries a tip, and RecordType and LabeledRecord of
// components/records/labeled-record.tsx. Each assert compares a text or a boolean.
import assert from "node:assert/strict"

import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { CodeTip } from "@/components/feedback/code-tip"
import { LabeledRecord, RecordType } from "@/components/records/labeled-record"
import { PhoneLabel } from "@/components/tables/phone-label"

const INFO = "How long other servers keep the record, in seconds."

// Opens a tip, waits for its popup, and gives the words of the popup: its name and its description.
async function openedBy(open: () => Promise<void>, code: string): Promise<string> {
  await open()
  const popup = await screen.findByRole("dialog", { name: code })
  const described = document.getElementById(popup.getAttribute("aria-describedby") ?? "")
  return `${popup.getAttribute("aria-label")}: ${described?.textContent}`
}

test("CodeTip is a button that opens its description on a click, named by the code", async () => {
  const user = userEvent.setup()
  render(<CodeTip info={INFO}>TTL</CodeTip>)
  const button = screen.getByRole("button", { name: "TTL" })
  assert.equal(button.getAttribute("type"), "button")
  assert.equal(await openedBy(() => user.click(button), "TTL"), `TTL: ${INFO}`)
})

test("CodeTip opens on Enter, and on a pointer that rests on it", async () => {
  const user = userEvent.setup()
  const view = render(<CodeTip info={INFO}>TTL</CodeTip>)
  await user.tab()
  assert.equal(await openedBy(() => user.keyboard("{Enter}"), "TTL"), `TTL: ${INFO}`)
  view.unmount()
  render(<CodeTip info={INFO}>TTL</CodeTip>)
  assert.equal(await openedBy(() => user.hover(screen.getByRole("button", { name: "TTL" })), "TTL"), `TTL: ${INFO}`)
})

test("CodeTip shows a code without a description as plain text, with no button", () => {
  render(<CodeTip info={null}>TYPE65000</CodeTip>)
  assert.equal(screen.queryByRole("button") === null, true, "a button is there")
  assert.equal(screen.getByText("TYPE65000").tagName, "SPAN")
})

test("the label of a phone cell with info opens its tip, and one with no info is text", async () => {
  const user = userEvent.setup()
  const view = render(<PhoneLabel text="TTL" info={INFO} />)
  const button = screen.getByRole("button", { name: "TTL" })
  assert.equal(await openedBy(() => user.click(button), "TTL"), `TTL: ${INFO}`)
  view.unmount()
  render(<PhoneLabel text="Name" />)
  assert.equal(screen.queryByRole("button") === null, true, "a button is there")
})

test("RecordType describes a type that the console knows, also after its class, and shows another as text", async () => {
  const user = userEvent.setup()
  const view = render(<RecordType type="AAAA" />)
  assert.equal(
    await openedBy(() => user.click(screen.getByRole("button", { name: "AAAA" })), "AAAA"),
    "AAAA: IPv6 address",
  )
  view.unmount()
  const classed = render(<RecordType type="CH AAAA" />)
  assert.equal(
    await openedBy(() => user.click(screen.getByRole("button", { name: "CH AAAA" })), "CH AAAA"),
    "CH AAAA: IPv6 address",
  )
  classed.unmount()
  render(<RecordType type="TYPE65000" />)
  assert.equal(screen.queryByRole("button") === null, true, "a button is there")
})

test("a record shown as a line labels its parts, and its TTL and its type open their tips", async () => {
  const user = userEvent.setup()
  render(<LabeledRecord record={{ owner: "www", ttl: "300", type: "AAAA", data: "2001:db8::1" }} ttlInfo={INFO} />)
  const line = screen.getByText("www").parentElement?.parentElement
  assert.equal(line?.textContent, "Name wwwTTL 300Type AAAAData 2001:db8::1")
  assert.equal(await openedBy(() => user.click(screen.getByRole("button", { name: "TTL" })), "TTL"), `TTL: ${INFO}`)
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the tip of TTL is open"))
  assert.equal(
    await openedBy(() => user.click(screen.getByRole("button", { name: "AAAA" })), "AAAA"),
    "AAAA: IPv6 address",
  )
})
