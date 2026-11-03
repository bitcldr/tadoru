import assert from "node:assert/strict"
import { test } from "node:test"

import { pathHidden, pathView, slidOutStep } from "../../../features/query-log/path-view.ts"

test("with no row and no form, nothing shows", () => {
  assert.equal(pathView(false, false), "none")
})

test("the path shows alone until the form opens", () => {
  assert.equal(pathView(true, false), "path")
  assert.equal(pathHidden("path"), false)
  assert.equal(pathHidden("none"), false)
})

test("the form shows alone, and the path is hidden", () => {
  assert.equal(pathView(true, true), "form")
  assert.equal(pathHidden("form"), true)
})

test("the sheet stays hidden while the form is on screen, also after the row closes", () => {
  assert.equal(pathView(false, true), "form")
  assert.equal(pathHidden(pathView(false, true)), true)
})

test("after the slide-out the path comes back and the button takes the focus", () => {
  assert.deepEqual(slidOutStep(true, false), { formShown: false, focusBack: true })
  assert.equal(pathView(true, slidOutStep(true, false).formShown), "path")
})

test("with the panel closing, the path does not come back and the button takes no focus", () => {
  assert.deepEqual(slidOutStep(false, false), { formShown: false, focusBack: false })
  assert.equal(pathView(false, slidOutStep(false, false).formShown), "none")
})

test("a form that opened again during the slide-out stays shown, with no focus move", () => {
  assert.deepEqual(slidOutStep(true, true), { formShown: true, focusBack: false })
})

test("the end of the form that was left on screen resets the shown state (the unmount case)", () => {
  // An unmounting button reports false: the sheet shows again if its row is open.
  assert.equal(pathView(true, false), "path")
  assert.equal(pathView(false, false), "none")
})
