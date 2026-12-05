// The leave guard of contexts/unsaved.tsx: a move of the router asks first while a page reports a
// change. A page can give the words of its question, such as for a secret that the server shows
// once. Without them, the question counts the changes. Each assert compares a text or a number.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { type LeaveWords, useUnsaved } from "@/contexts/unsaved"
import i18n from "@/i18n"

import { renderPage, serve } from "../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})
const SECRET_WORDS: LeaveWords = { title: "sharedKeys.leaveTitle", text: "sharedKeys.leaveText" }

// A page that reports its changes, with the words that the test gives.
function pageOf(count: number, leaveWords?: LeaveWords) {
  return function Reporting() {
    useUnsaved(count, leaveWords)
    return <p>The page of the test</p>
  }
}

async function askOf(count: number, leaveWords?: LeaveWords) {
  serve(() => undefined)
  const { router } = renderPage(pageOf(count, leaveWords), { route: "here", at: "/here/" })
  await screen.findByText("The page of the test")
  void router.navigate({ to: "/there/" as never })
  return screen.findByRole("alertdialog")
}

test("a page that gives the words of a secret asks with them", async () => {
  const ask = await askOf(1, SECRET_WORDS)
  assert.equal(within(ask).getByRole("heading").textContent, words("sharedKeys.leaveTitle"))
  assert.equal(within(ask).getByText(words("sharedKeys.leaveText")).textContent, words("sharedKeys.leaveText"))
  assert.equal(within(ask).queryAllByText(words("unsaved.description", { count: 1 })).length, 0)
})

test("a page that gives no words asks with the usual words and the count of its changes", async () => {
  const ask = await askOf(2)
  assert.equal(within(ask).getByRole("heading").textContent, words("unsaved.title"))
  assert.equal(
    within(ask).getByText(words("unsaved.description", { count: 2 })).textContent,
    words("unsaved.description", { count: 2 }),
  )
})

test("Leave of the question of a secret goes ahead", async () => {
  const user = userEvent.setup()
  const ask = await askOf(1, SECRET_WORDS)
  await user.click(within(ask).getByRole("button", { name: words("unsaved.leave") }))
  await waitFor(() => assert.equal(screen.queryAllByRole("alertdialog").length, 0))
})

test("a page with no change moves at once", async () => {
  serve(() => undefined)
  const { router } = renderPage(pageOf(0, SECRET_WORDS), { route: "here", at: "/here/" })
  await screen.findByText("The page of the test")
  await router.navigate({ to: "/there/" as never })
  assert.equal(router.state.location.pathname, "/there/")
  assert.equal(screen.queryAllByRole("alertdialog").length, 0)
})
