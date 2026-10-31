import type { QueryClient } from "@tanstack/react-query"
import { createRoute, createRouter, lazyRouteComponent, Outlet, redirect } from "@tanstack/react-router"

import { AccountsPage } from "@/components/accounts/admin-page"
import { YourAccount } from "@/components/accounts/your-account"
import { Blocklists } from "@/components/blocklists/page"
import { CacheBrowser } from "@/components/cache/page"
import { Devices } from "@/components/devices/page"
import { NotFoundPage } from "@/components/feedback/not-found"
import { QueryLog } from "@/components/queries/page"
import { History } from "@/components/revisions/page"
import { Rules } from "@/components/rules/page"
import { LoginPage } from "@/components/session/login-page"
import { SetupPage } from "@/components/session/setup-page"
import { SettingsForm } from "@/components/settings/form"
import { AuthFrame } from "@/components/shell/auth-frame"
import { DashboardFrame } from "@/components/shell/dashboard-frame"
import { Zones } from "@/components/zones/page"
import { ZonePage } from "@/components/zones/zone-page"
import { parseSearch, stringifySearch, textKeys } from "@/lib/nav-target"
import { oldZoneAddress } from "@/lib/navigation"
import { overviewSearch } from "@/lib/polling/overview-range"
import { logSearch } from "@/lib/polling/log-filters"
import { BLOCKING_SCOPE } from "@/lib/settings/blocking"

import { CrashPage, FramedCrashPage, rootRoute } from "./root"

// The route table of the console (docs/01-foundation/06-single-page-app.md). Two layout routes have
// no path of their own: auth holds login and setup, and dashboard holds every other page in its
// frame. Each page is a component of components/.

const auth = createRoute({
  getParentRoute: () => rootRoute,
  id: "auth",
  component: () => (
    <AuthFrame>
      <Outlet />
    </AuthFrame>
  ),
})

const dashboard = createRoute({
  getParentRoute: () => rootRoute,
  id: "dashboard",
  component: () => (
    <DashboardFrame>
      <Outlet />
    </DashboardFrame>
  ),
})

// Each page of the dashboard is a route with its path, its component and the keys of the query string
// that it reads (validateSearch). A key that the address does not hold stays out of the search, so the
// page applies its default, and no link writes a default into the address. An error in the page shows in
// the frame, so the sidebar stays.
const inFrame = { getParentRoute: () => dashboard, errorComponent: FramedCrashPage } as const
const tabSearch = (search: Record<string, unknown>) => textKeys(search, ["tab"])

const login = createRoute({
  getParentRoute: () => auth,
  path: "login",
  validateSearch: (search: Record<string, unknown>) => textKeys(search, ["next"]),
  component: LoginPage,
})
const setup = createRoute({ getParentRoute: () => auth, path: "setup", component: SetupPage })

// Only the overview loads its code on demand, because Recharts is large.
const overview = createRoute({
  ...inFrame,
  path: "/",
  validateSearch: overviewSearch,
  component: lazyRouteComponent(() => import("@/components/overview/page"), "Overview"),
})
const queries = createRoute({ ...inFrame, path: "queries", validateSearch: logSearch, component: QueryLog })
const cache = createRoute({
  ...inFrame,
  path: "cache",
  validateSearch: (search: Record<string, unknown>) => textKeys(search, ["name", "server"]),
  component: CacheBrowser,
})
const blocklists = createRoute({ ...inFrame, path: "blocklists", component: Blocklists })
const rules = createRoute({ ...inFrame, path: "rules", validateSearch: tabSearch, component: Rules })
const devices = createRoute({ ...inFrame, path: "devices", component: Devices })
const zones = createRoute({ ...inFrame, path: "zones", component: Zones })

// The page of one zone. A saved link of the old form, /zones/zone/?id=<id>, opens /zones/<id>/ in its
// place, and Back does not return to it (ADR-047). The route declares id for that link only.
const zone = createRoute({
  ...inFrame,
  path: "zones/$id",
  validateSearch: (search: Record<string, unknown>) => textKeys(search, ["id"]),
  beforeLoad: ({ params, search }) => {
    const id = oldZoneAddress(params, search)
    if (id !== null) throw redirect({ to: "/zones/$id/", params: { id }, replace: true })
  },
  component: ZonePage,
})

const dns = createRoute({
  ...inFrame,
  path: "settings/dns",
  validateSearch: tabSearch,
  component: () => <SettingsForm file="server" />,
})
const node = createRoute({
  ...inFrame,
  path: "settings/node",
  validateSearch: tabSearch,
  component: () => <SettingsForm file="node" />,
})
// The single settings of blocking.toml. The Blocklists and Rules pages change its four lists (ADR-040).
const blocking = createRoute({
  ...inFrame,
  path: "settings/blocking",
  validateSearch: tabSearch,
  component: () => <SettingsForm file="blocking" scope={BLOCKING_SCOPE} />,
})
const accounts = createRoute({ ...inFrame, path: "settings/accounts", component: AccountsPage })
const history = createRoute({
  ...inFrame,
  path: "settings/history",
  validateSearch: (search: Record<string, unknown>) => textKeys(search, ["revision"]),
  component: History,
})
const account = createRoute({ ...inFrame, path: "account", validateSearch: tabSearch, component: YourAccount })

const routeTree = rootRoute.addChildren({
  auth: auth.addChildren({ login, setup }),
  dashboard: dashboard.addChildren({
    overview,
    queries,
    cache,
    blocklists,
    rules,
    devices,
    zones,
    zone,
    dns,
    node,
    blocking,
    accounts,
    history,
    account,
  }),
})

// Every link ends in "/". The query string is plain text, so every value is a string, as it is in
// the address. No page of the router draws: the console has its own error and "not found" pages.
export function makeRouter(queryClient: QueryClient) {
  return createRouter({
    routeTree,
    context: { queryClient },
    trailingSlash: "always",
    // Back and Forward bring a page back to where it was. The router keeps the positions in
    // sessionStorage. A position is no secret, so ADR-003 allows it.
    scrollRestoration: true,
    parseSearch,
    stringifySearch,
    defaultNotFoundComponent: NotFoundPage,
    defaultErrorComponent: CrashPage,
  })
}

// Link, useNavigate and useSearch know the routes of the table, and check each target.
declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof makeRouter>
  }
}
