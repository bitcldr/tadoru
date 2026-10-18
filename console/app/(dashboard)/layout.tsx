"use client"

import { usePathname, useRouter } from "next/navigation"
import { useEffect } from "react"

import { ContractLine } from "@/components/shell/contract-line"
import { ShellSidebar } from "@/components/shell/sidebar"
import { TopBar } from "@/components/shell/top-bar"
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar"
import { useSession } from "@/contexts/session"
import { loginAddress } from "@/lib/session/login-address"
import { isLoggingOut } from "@/lib/session/store"

// The frame of every page: the sidebar, the top bar and the contract line.
// A visitor without a session goes to the login page, with this page in
// next. The session lives in memory, so a reload goes there too. This layout
// is the one place that opens the login page when a session ends: after a
// 401, and after Log out, which opens it with no next.
export default function DashboardLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  const session = useSession()
  const router = useRouter()
  const pathname = usePathname()

  useEffect(() => {
    if (session) return
    router.replace(loginAddress(pathname, isLoggingOut()))
  }, [session, router, pathname])

  if (!session) return null

  return (
    <SidebarProvider>
      <ShellSidebar identity={session.identity} />
      <SidebarInset>
        <ContractLine />
        <TopBar />
        <div className="flex-1">{children}</div>
      </SidebarInset>
    </SidebarProvider>
  )
}
