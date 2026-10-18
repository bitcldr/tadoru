"use client"

import { EmptyPage } from "@/components/shell/empty-page"
import { useSession } from "@/contexts/session"
import { ACCOUNTS_PATH, canOpen } from "@/lib/navigation"

// The sidebar hides Accounts from a user who is not an administrator. A user
// who opens the address anyway sees that the page is closed to them.
export default function AccountsPage() {
  const session = useSession()
  // The dashboard layout shows no page without a session. The check on null
  // is there for the type only.
  const allowed = session ? canOpen(session.identity.role, ACCOUNTS_PATH) : false
  if (!allowed) return <EmptyPage title="nav.accounts" emptyTitle="accounts.adminOnly" />
  return <EmptyPage title="nav.accounts" description="emptyPage.accounts" />
}
