// FileField of components/forms/file-field.tsx, rendered: the button "Choose a file" named with the
// label of the field, and the line of the chosen file with its size, in the words of the table of
// docs/01-foundation/04-feedback.md. Each assert compares a text.
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { useState } from "react"
import { test } from "vitest"

import { FileField } from "@/components/forms/file-field"

function Field() {
  const [file, setFile] = useState<File | null>(null)
  return (
    <FileField
      label="blocklists.dialog.uploadFile"
      help="blocklists.dialog.uploadAbout"
      file={file}
      maxBytes={1 << 24}
      error={null}
      attempt={0}
      onChange={setFile}
    />
  )
}

test("the field names its button with its label, and a picked file shows its name and its size", async () => {
  const user = userEvent.setup()
  render(<Field />)
  const button = screen.getByRole("button", { name: "File Choose a file" })
  assert.equal(button.textContent, "Choose a file")
  const input = document.querySelector('input[type="file"]') as HTMLInputElement
  await user.upload(input, new File(["x".repeat(8397)], "ours.txt", { type: "text/plain" }))
  const chosen = await screen.findByText(/ours\.txt/)
  assert.equal(chosen.id !== "" && button.getAttribute("aria-describedby")?.split(" ").includes(chosen.id), true)
  assert.equal(chosen.textContent, "ours.txt, 8.2 KiB")
})
