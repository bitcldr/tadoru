// What this tab does when another tab of the browser changed the session, and when it wakes. No React here.
import type { QueryClient } from "@tanstack/query-core"

import * as session from "../session/store.ts"
import { closeTabs, onTabMessage, openTabs, type TabChannel, type TabMessage } from "../session/tabs.ts"
import { forgetWrongCodes } from "../session/wrong-codes.ts"
import { renewed } from "./client.ts"
import { forgetAnswers } from "./end-session.ts"
import { dropToasts } from "../feedback/toast.ts"
import { lookAtSession, readSessionAnew } from "./session.ts"

export type TabPlay = {
  // Runs a change of the store, and ends when the pages that it takes away are gone (flushSync).
  apply?: (change: () => void) => void
  open?: () => TabChannel | null
  send?: typeof fetch
}

// Follows the other tabs until the answer is called. A message of another tab takes every page away at once,
// with each secret that it shows or holds, and the answers in the cache. After a logout, the login page opens.
// After a login or a change of the second factor, the tab reads the session of the cookie again.
// A tab in the back-forward cache gets no message, and a browser can have no channel. So a tab that comes back
// asks the server whether the session is still the one that it shows.
export function followTabs(client: QueryClient, { apply = (change) => change(), open, send }: TabPlay = {}) {
  // The pages go first, so none of their queries reads again.
  function drop(change: () => void): void {
    const hadPages = session.state().kind !== "none"
    apply(() => {
      dropToasts()
      change()
    })
    if (hadPages) forgetAnswers(client)
  }

  function startAgain(): Promise<void> {
    drop(session.restart)
    return readSessionAnew(client, send)
  }

  // `isWhole` looks at the second factor too, for a tab that can have missed a change of it. `slept` is true for a
  // page of the back-forward cache, which shows nothing until the server answers. So a read that fails takes the
  // page away then, and at no other look, because it says nothing about the session.
  async function look({ isWhole = false, slept = false }): Promise<void> {
    // A request of this tab can bring the new cookie itself.
    await renewed()
    if (session.get() === null) return
    const found = await lookAtSession(isWhole, send)
    if (found === "changed" || (found === "failed" && slept)) await startAgain()
  }

  function take({ kind, ends }: TabMessage): void {
    const held = session.get()
    if (kind === "ended" || (held !== null && isOld(kind, ends, held.expiresAt))) return void look({ isWhole: true })
    if (kind === "logout") return drop(() => session.clear(undefined, "logout"))
    if (kind === "login") forgetWrongCodes()
    void startAgain()
  }

  // The page stays invisible in the back-forward cache, so it shows nothing of a session that ended meanwhile.
  function onHide(event: PageTransitionEvent): void {
    closeTabs()
    if (event.persisted && session.get() !== null) document.documentElement.style.visibility = "hidden"
  }
  function onShow(event: PageTransitionEvent): void {
    if (!event.persisted) return
    openTabs(open)
    void look({ isWhole: true, slept: true }).finally(() => document.documentElement.style.removeProperty("visibility"))
  }
  function onVisible(): void {
    if (document.visibilityState === "visible" && session.state().kind === "active") void look({})
  }

  openTabs(open)
  const stop = onTabMessage(take)
  window.addEventListener("pagehide", onHide)
  window.addEventListener("pageshow", onShow)
  document.addEventListener("visibilitychange", onVisible)
  return () => {
    stop()
    closeTabs()
    window.removeEventListener("pagehide", onHide)
    window.removeEventListener("pageshow", onShow)
    document.removeEventListener("visibilitychange", onVisible)
  }
}

// Whether the message can be about a session from before the one of this tab. Then the server says what holds.
// The message of a login names the new session, which this tab can have already.
function isOld(kind: TabMessage["kind"], ends: number | undefined, held: number | undefined): boolean {
  if (ends === undefined || held === undefined) return false
  return kind === "login" ? held >= ends : held > ends
}
