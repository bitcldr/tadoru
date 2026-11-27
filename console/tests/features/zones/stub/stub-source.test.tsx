// StubSource of the Add panel with StubServers, which takes the apex, the rows and a function of
// the rows: a row adds, changes and goes, and a server inside the zone gets its Addresses. Each
// assert compares a text or a count, never an element.
import assert from "node:assert/strict"
import { useState } from "react"

import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { type AddDraft, EMPTY_ADD } from "@/features/zones/add"
import { StubSource } from "@/features/zones/stub/stub-source"

import { english } from "../../../helpers.ts"

const words = (key: string, values: Record<string, string | number> = {}) =>
  Object.entries(values).reduce(
    (text, [name, value]) => text.replace(`{{${name}}}`, String(value)),
    String(english(key)),
  )

const drafts: AddDraft[] = []

function Host() {
  const [draft, setDraft] = useState<AddDraft>({ ...EMPTY_ADD, kind: "stub", name: "corp.example", source: "listed" })
  const onDraft = (next: AddDraft) => {
    drafts.push(next)
    setDraft(next)
  }
  return <StubSource draft={draft} onDraft={onDraft} missing={null} idPrefix="test" />
}

test("the rows of the servers change, add and go through the draft of the Add panel", async () => {
  const user = userEvent.setup()
  render(<Host />)
  await user.type(screen.getByRole("textbox", { name: words("zones.stub.server", { number: 1 }) }), "dc1.corp.example")
  // A server inside the zone gets its Addresses.
  await user.type(screen.getByRole("textbox", { name: words("zones.stub.serverAddresses") }), "10.0.0.53")
  await user.click(screen.getByRole("button", { name: words("zones.stub.addServer") }))
  assert.deepEqual(drafts.at(-1)?.servers, [
    { name: "dc1.corp.example", addresses: "10.0.0.53" },
    { name: "", addresses: "" },
  ])
  await user.click(screen.getByRole("button", { name: words("zones.stub.removeServer", { number: 1 }) }))
  assert.deepEqual(drafts.at(-1)?.servers, [{ name: "", addresses: "" }])
  assert.equal(drafts.at(-1)?.name, "corp.example")
})
