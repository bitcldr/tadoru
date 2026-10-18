"use client"

import { usePathname, useRouter } from "next/navigation"
import { useEffect } from "react"

import { ContractLine } from "@/components/shell/contract-line"
import { ShellSidebar } from "@/components/shell/sidebar"
import { TopBar } from "@/components/shell/top-bar"
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar"
import { useSession } from "@/contexts/session"
import { loginAddress } from "@/lib/session/login-address"

// The frame of every page: the sidebar, the top bar and the contract line.
// A visitor without a session goes to the login page, with this page in
// next. The session lives in memory, so a reload goes there too.
export default function DashboardLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  const session = useSession()
  const router = useRouter()
  const pathname = usePathname()

  useEffect(() => {
    if (session) return
    router.replace(loginAddress(pathname) ?? "/login/")
  }, [session, router, pathname])

  if (!session) return null

  return (
    <SidebarProvider>
      <ShellSidebar role={session.identity.role} />
      <SidebarInset>
        <ContractLine />
        <TopBar user={session.identity.user} />
        <div className="flex-1">{children}</div>
      </SidebarInset>
    </SidebarProvider>
  )
}
