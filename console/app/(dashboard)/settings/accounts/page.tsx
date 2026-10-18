"use client"

import { EmptyPage } from "@/components/shell/empty-page"
import { useSession } from "@/contexts/session"
import { canOpen } from "@/lib/navigation"

// The sidebar hides Accounts from a user who is not an administrator. A user
// who opens the address anyway sees that the page is closed to them.
export default function AccountsPage() {
  const session = useSession()
  const allowed = session ? canOpen(session.identity.role, "/settings/accounts/") : false
  if (!allowed) return <EmptyPage title="nav.accounts" emptyTitle="accounts.adminOnly" />
  return <EmptyPage title="nav.accounts" description="emptyPage.accounts" />
}
