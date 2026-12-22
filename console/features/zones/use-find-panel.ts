import { useNavigate, useSearch } from "@tanstack/react-router"
import { useEffect } from "react"

import { useApi } from "@/contexts/api"
import { useFoundMark } from "@/hooks/use-found-mark"
import type { Problem } from "@/lib/api/problem"
import type { ZoneRow } from "@/lib/api/zones"

import { panelStep, TRANSFERS_PANEL_ID, transfersTab } from "./view"

// Acts on ?panel= in the address of the page of a zone, which a link of
// another page writes (panelStep in view.ts). Once the page knows whether the
// panel shows, the hook takes the key out of the address with replace. Where
// the panel shows, it then scrolls the panel into the middle of the screen,
// focuses it and marks it, as a settings page does with ?setting=. The page
// calls it before each of its early returns, so the key also goes from the
// page of a zone that is gone or that did not read. The effect runs again only
// when the step changes, and the replace takes the key out, so a later read
// or "Try again" finds no key and moves no focus.
export function useFindPanel(read: { zone: Pick<ZoneRow, "kind"> | null; problem: Problem | null; reading: boolean }) {
  const navigate = useNavigate()
  const panel = useSearch({ strict: false, select: (search) => search.panel })
  const api = useApi().kind
  const mark = useFoundMark()
  const step = panelStep(panel, read, api)
  const kind = read.zone?.kind

  useEffect(() => {
    if (step !== "show" && step !== "drop") return
    // A move of the query string alone: the page keeps its place, and the
    // leave guard does not ask, because panel is a view key.
    // The panel is in a tab, so the same move opens that tab.
    const tab = step === "show" ? { tab: transfersTab(kind) } : {}
    const moved = navigate({
      to: "./",
      search: (old: Record<string, unknown>) => ({ ...old, ...tab, panel: undefined }),
      replace: true,
      resetScroll: false,
    })
    if (step === "drop") return
    // The scroll waits for the end of the move and one frame more, because
    // the router puts the scroll of the page back when a move ends. A panel
    // with no line to show is not on the page, and then nothing moves.
    void moved.then(() =>
      requestAnimationFrame(() => {
        const section = document.getElementById(TRANSFERS_PANEL_ID)
        if (section === null) return
        section.focus({ preventScroll: true })
        section.scrollIntoView({ block: "center" })
        mark(section)
      }),
    )
  }, [step, kind, navigate, mark])
}
