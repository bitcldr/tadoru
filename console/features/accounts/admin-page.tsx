import { Accounts } from "@/features/accounts/page"
import { EmptyPage } from "@/components/shell/empty-page"
import { useSession } from "@/contexts/session"
import { ACCOUNTS_PATH, canOpen } from "@/lib/navigation"

// The sidebar hides Accounts from a user who is not an administrator. A user
// who opens the address anyway sees that the page is closed to them.
export function AccountsPage() {
  const session = useSession()
  const allowed = canOpen(session, ACCOUNTS_PATH)
  if (!allowed) return <EmptyPage title="nav.accounts" emptyTitle="accounts.adminOnly" />
  return <Accounts />
}
