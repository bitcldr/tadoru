import { useNavigate, useSearch } from "@tanstack/react-router"
import { type RefObject, useEffect, useRef } from "react"

import type { SettingsFile } from "@/lib/drafts/fields"

import { MARK_MILLISECONDS, type SettingStep, settingStep } from "./find"

// Acts on ?setting= in the address, which the search box writes: it opens
// the tab of the setting, takes the key out of the address, then scrolls the
// setting into view, focuses it and marks it for a moment (settingStep in
// find.ts). The form calls it once the read of its file is in, so the
// setting is on the page. The three settings routes serve one form, so the
// hook reads the query string with strict: false, as useAddressTab does.
export function useFind(file: SettingsFile, active: string) {
  const navigate = useNavigate()
  const key = useSearch({ strict: false, select: (search) => search.setting ?? null })
  // The tab as the address holds it, so the address keeps no tab that it did
  // not hold, as each link of the console leaves a default out.
  const tab = useSearch({ strict: false, select: (search) => search.tab })
  // The mark that shows now, so a second pick starts it again.
  const mark = useRef<Mark | null>(null)

  useEffect(() => {
    if (key === null) return
    const step = settingStep(file, key, active)
    // A move of the query string alone: the page keeps its place, and the
    // leave guard does not ask, because tab and setting are view keys.
    const replace = (search: { tab?: string; setting?: string }) =>
      navigate({ to: "./", search, replace: true, resetScroll: false })
    if (step.kind === "open") {
      void replace({ tab: step.tab, setting: key })
      return
    }
    // The scroll waits for the end of the move and one frame more, because
    // the router puts the scroll of the page back when a move ends.
    void replace({ tab }).then(() => {
      if (step.kind === "show") requestAnimationFrame(() => show(step, mark))
    })
  }, [key, tab, file, active, navigate])
}

// The element that shows the mark, and the timer that takes it away.
type Mark = { element: HTMLElement; timer: number }

// Gives the focus to the first part that takes it: the input, else the row
// of a setting with no input, else the section of a setting that the draft
// hides. A row and a section take the focus only from here, so Tab never
// stops on them. Then it scrolls the row or the section into the middle of
// the screen, and marks it.
function show(step: Extract<SettingStep, { kind: "show" }>, mark: RefObject<Mark | null>) {
  const marked = step.mark.map((id) => document.getElementById(id)).find((element) => element !== null)
  for (const id of step.focus) {
    const element = document.getElementById(id)
    if (element === null) continue
    if (step.mark.includes(id) && !element.hasAttribute("tabindex")) element.tabIndex = -1
    element.focus({ preventScroll: true })
    // A switch hands the focus from its hidden input to the visible switch,
    // so any focus inside the row counts.
    if (document.activeElement === element || marked?.contains(document.activeElement)) break
  }
  if (marked === undefined) return
  marked.scrollIntoView({ block: "center" })
  // The mark is an attribute that app/globals.css draws, so a render of the
  // form does not take it away. A second pick takes the old mark away and
  // reads the layout once, so the fade starts again.
  const old = mark.current
  if (old !== null) {
    window.clearTimeout(old.timer)
    delete old.element.dataset.found
    void marked.offsetWidth
  }
  marked.dataset.found = ""
  const timer = window.setTimeout(() => {
    delete marked.dataset.found
    mark.current = null
  }, MARK_MILLISECONDS)
  mark.current = { element: marked, timer }
}
