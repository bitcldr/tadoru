"use client"

import { usePathname, useRouter } from "next/navigation"
import { useEffect } from "react"

import { Loading } from "@/components/feedback/states"
import { ContractLine } from "@/components/shell/contract-line"
import { SessionUnreachable } from "@/components/shell/session-unreachable"
import { ShellSidebar } from "@/components/shell/sidebar"
import { TopBar } from "@/components/shell/top-bar"
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar"
import { BlockingProvider } from "@/contexts/blocking"
import { useSessionState } from "@/contexts/session"
import { UnsavedProvider } from "@/contexts/unsaved"
import { loginAddress } from "@/lib/session/login-address"
import { sidebarOpenFromCookie } from "@/lib/sidebar-state"

// The frame of every page: the sidebar, the top bar and the contract line.
// BlockingProvider holds the state of the blocking switch, so the top bar
// and the page share one copy of it. UnsavedProvider is the leave guard of
// the links of the shell and of "Log out".
// A visitor without a session goes to the login page, with this page and its
// query string in next. After a reload, the frame waits for the read of the
// session, and shows gray bars until it comes back. A read that did not reach
// the server shows its failure, with "Try again". This layout is the one place that opens the login page when a session
// ends: after a 401, and after Log out, which opens it with no next.
// The sidebar shows only with a session, which exists only in the browser.
// So the layout can read the sidebar cookie here, before the first paint of
// the sidebar, and the static HTML never holds it.
export default function DashboardLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  const state = useSessionState()
  const router = useRouter()
  const pathname = usePathname()

  useEffect(() => {
    if (state.kind !== "none") return
    // The effect runs only in the browser, so window is there. useSearchParams
    // would need a Suspense boundary around the whole frame.
    router.replace(loginAddress(`${pathname}${window.location.search}`, state.reason))
  }, [state, router, pathname])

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
    <UnsavedProvider>
      <SidebarProvider defaultOpen={sidebarOpenFromCookie(document.cookie)}>
        <ShellSidebar session={state.session} />
        <SidebarInset>
          <ContractLine />
          <BlockingProvider>
            <TopBar />
            <div className="flex-1">{children}</div>
          </BlockingProvider>
        </SidebarInset>
      </SidebarProvider>
    </UnsavedProvider>
  )
}
