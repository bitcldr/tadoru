import type { QueryClient } from "@tanstack/react-query"
import { createRootRouteWithContext, type ErrorComponentProps, Outlet } from "@tanstack/react-router"

import { CrashMessage } from "@/components/feedback/crash"
import { NotFoundPage } from "@/components/feedback/not-found"
import { Providers } from "@/components/providers"

// The error page of the router. "Try again" draws the failed part again.
export function CrashPage({ reset }: ErrorComponentProps) {
  return <CrashMessage retry={reset} />
}

// The error page of a page of the dashboard, inside its frame.
export function FramedCrashPage({ reset }: ErrorComponentProps) {
  return <CrashMessage retry={reset} framed />
}

function Root() {
  return (
    <Providers>
      <Outlet />
    </Providers>
  )
}

// What every route gets from the router: the one cache of queries.
export type RouterContext = { queryClient: QueryClient }

// The root of the route table: the providers, the error page and the "not found" page.
export const rootRoute = createRootRouteWithContext<RouterContext>()({
  component: Root,
  errorComponent: CrashPage,
  notFoundComponent: NotFoundPage,
})
