import { useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { type ComponentType, type ReactNode, useEffect, useRef } from "react"

import { Loading } from "@/components/feedback/states"
import { ContractLine } from "@/components/shell/contract-line"
import { PageGuard } from "@/components/shell/page-guard"
import { ReleaseToast } from "@/components/shell/release-toast"
import { SessionUnreachable } from "@/components/shell/session-unreachable"
import { ShellSidebar } from "@/components/shell/sidebar"
import { TopBar } from "@/components/shell/top-bar"
import { WrongCodes } from "@/components/shell/wrong-codes"
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar"
import { BlockingProvider } from "@/contexts/blocking"
import { CrumbProvider } from "@/contexts/crumb"
import { useSessionState } from "@/contexts/session"
import { UnsavedProvider } from "@/contexts/unsaved"
import { leaveSession } from "@/lib/api/end-session"
import { loginAddress } from "@/lib/session/login-address"
import type { Session } from "@/lib/session/store"
import { sidebarOpenFromCookie } from "@/lib/sidebar-state"

type DashboardFrameProps = Readonly<{
  gate: ComponentType<{ session: Session; children: ReactNode }>
  children: ReactNode
}>

// The frame of every page but login and setup: the sidebar, the top bar, the contract line and the
// guard of the page.
// On a wide screen, the page sits in a rounded panel with a small margin, on
// the gray of the sidebar (the inset sidebar of shadcn). The contract line and
// the top bar are at the top of the panel.
// BlockingProvider holds the state of the blocking switch, so the top bar
// and the page share one copy of it. UnsavedProvider is the leave guard of
// every move of the router and of "Log out". CrumbProvider carries the name
// of the object that a page shows, such as a zone, to the top bar.
// A visitor without a session goes to the login page, with this page and its
// query string in next. After a reload, the frame waits for the read of the
// session, and shows gray bars until it comes back. A read that did not reach
// the server shows its failure, with "Try again". This frame is the one place that opens the login page when a session
// ends: after a 401, and after Log out, which opens it with no next. Then it
// drops the answers of the session from the cache of queries.
// The sidebar shows only with a session, which exists only in the browser.
// So the frame can read the sidebar cookie here, before the first paint of
// the sidebar, and the static HTML never holds it.
// `Gate` stands in front of all of it, for a session that the server lets do one thing alone. It draws its own
// page or the frame, and a frame that it does not draw reads nothing.
export function DashboardFrame({ gate: Gate, children }: DashboardFrameProps) {
  const state = useSessionState()
  const navigate = useNavigate()
  const client = useQueryClient()
  const pageRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (state.kind !== "none") return
    // The path and the query string both come from the address of the window
    // when the effect runs. The router can hold the next path before the
    // window shows it, and the two would then not match. The answers of the
    // session go only after the move, when no page watches them.
    const { pathname, search } = window.location
    const href = loginAddress(`${pathname}${search}`, state.reason)
    void leaveSession(client, () => navigate({ href, replace: true, ignoreBlocker: true }))
  }, [state, navigate, client])

  if (state.kind === "unreachable") return <SessionUnreachable problem={state.problem} />
  if (state.kind === "reading") {
    return (
      <main className="mx-auto w-full max-w-md px-4 py-16">
        <Loading rows={3} />
      </main>
    )
  }
  if (state.kind === "none") return null

  return (
    <Gate session={state.session}>
      <UnsavedProvider>
        <SidebarProvider defaultOpen={sidebarOpenFromCookie(document.cookie)}>
          <ShellSidebar session={state.session} />
          {/* A page that fits the window (Page) makes the panel as high as the window, less its margin.
            The primitive gives the panel a left margin when the sidebar
            hides fully. The rail of icons keeps its own room, so the margin
            goes, and the icons have 1rem on each side. */}
          <SidebarInset className="fit:has-data-[page=fit]:h-[calc(100svh-1rem)] min-w-0 md:peer-data-[variant=inset]:peer-data-[state=collapsed]:peer-data-[collapsible=icon]:ml-0">
            <ContractLine className="md:rounded-t-xl" />
            <BlockingProvider>
              <CrumbProvider>
                <TopBar />
                {/* The toast of a newer release reads GET /api/info, which is not open, so it
                  mounts only here, with a session. */}
                <ReleaseToast />
                <WrongCodes count={state.session.wrongCodesBefore} onClosed={() => pageRef.current?.focus()} />
                <div
                  ref={pageRef}
                  tabIndex={-1}
                  className="fit:has-data-[page=fit]:flex fit:has-data-[page=fit]:min-h-0 flex-1 flex-col outline-none"
                >
                  <PageGuard session={state.session}>{children}</PageGuard>
                </div>
              </CrumbProvider>
            </BlockingProvider>
          </SidebarInset>
        </SidebarProvider>
      </UnsavedProvider>
    </Gate>
  )
}
