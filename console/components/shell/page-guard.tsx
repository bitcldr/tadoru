import { Navigate, useMatches } from "@tanstack/react-router"

import { EmptyPage } from "@/components/shell/empty-page"
import {
  ACCOUNTS_PATH,
  canOpen,
  findPage,
  isCurrentPage,
  SECRETS_PATH,
  SIGN_IN_PATH,
  startPath,
} from "@/lib/navigation"
import type { Session } from "@/lib/session/store"

// The guard of every page of the frame. The sidebar hides a page that the account cannot open, and a
// person can still type its address. The page then does not mount, so it reads nothing, and an empty
// state says why. "/" is where a login and the mark of the sidebar go, so it opens the first page of
// the account in place of Overview.
// The path is the one of the page that the router draws, and not the address: while the next page
// loads, the last one still shows, and the rights of the next page say nothing about it.
export function PageGuard({ session, children }: { session: Session; children: React.ReactNode }) {
  const path = useMatches({ select: (matches) => matches.at(-1)?.pathname ?? "/" })
  if (canOpen(session, path)) return children
  if (isCurrentPage("/", path)) return <Navigate to={startPath(session)} replace />
  const title = findPage(path)?.item.label ?? ""
  // No right opens these three pages, so nobody can ask for one.
  if ([ACCOUNTS_PATH, SIGN_IN_PATH, SECRETS_PATH].some((admins) => isCurrentPage(admins, path))) {
    return <EmptyPage title={title} emptyTitle="accounts.adminOnly" />
  }
  return <EmptyPage title={title} emptyTitle="shell.closed" description="shell.askForRights" />
}
