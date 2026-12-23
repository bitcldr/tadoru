// WriteReview of components/forms/write-review.tsx, rendered alone. A write with a dry run gives
// the lines of its check, which show first, in a live region, each with its words. A write with no
// dry run, as the upload, the delete and the import of the blocklists and the rules give it, shows
// no line about a check. Each assert compares a text or a boolean, never an element.
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { type WriteNotice, WriteReview } from "@/components/forms/write-review"
import type { CheckLine } from "@/lib/drafts/check"

import { english } from "../../helpers.ts"

const words = (key: string) => String(english(key))

function show(check?: readonly CheckLine[], notice: WriteNotice | null = null) {
  render(
    <WriteReview
      from={{ kind: "alone", open: true, onClose: () => undefined }}
      line={{ key: "settings.save", values: {} }}
      facts={[{ label: { key: "zones.id", values: {} }, value: "home-arpa", mono: true }]}
      action="settings.save"
      sending={false}
      blocked={null}
      refusal={null}
      notice={notice}
      onSend={() => undefined}
      {...(check === undefined ? {} : { check })}
    />,
  )
}

test("a review with no check shows no line about a check", () => {
  show()
  assert.equal(screen.queryByRole("status") === null, true)
  assert.equal(screen.queryByText(words("settings.check.unsettled")) === null, true)
})

test("a review with a check shows its lines first, in order, in one live region", () => {
  show([
    { tone: "pine", phrase: { key: "settings.check.stale", values: {} } },
    { tone: "ochre", phrase: { key: "settings.check.provisional", values: {} } },
  ])
  const region = screen.getByRole("status")
  assert.deepEqual(
    [...region.querySelectorAll("p")].map((line) => line.textContent),
    [words("settings.check.stale"), words("settings.check.provisional")],
  )
  // The lines come before the change.
  const change = screen.getByText("home-arpa")
  assert.equal(Boolean(region.compareDocumentPosition(change) & Node.DOCUMENT_POSITION_FOLLOWING), true)
})

test("an empty list of lines shows nothing", () => {
  show([])
  assert.equal(screen.queryByRole("status") === null, true)
})

test("a busy Read again is marked off, keeps the focus and takes no click", async () => {
  const reads: number[] = []
  const phrase = { key: "settings.unknown", values: {} }
  show(undefined, { phrase, onReadAgain: () => reads.push(1), busy: true })
  const again = screen.getByRole("button", { name: words("settings.readAgain") })
  assert.equal(again.getAttribute("aria-disabled"), "true")
  assert.equal((again as HTMLButtonElement).disabled, false)
  await userEvent.setup().click(again)
  assert.equal(reads.length, 0)
})

test("Read again that is not busy reads", async () => {
  const reads: number[] = []
  show(undefined, { phrase: { key: "settings.unknown", values: {} }, onReadAgain: () => reads.push(1) })
  const again = screen.getByRole("button", { name: words("settings.readAgain") })
  assert.equal(again.getAttribute("aria-disabled"), null)
  await userEvent.setup().click(again)
  assert.equal(reads.length, 1)
})
