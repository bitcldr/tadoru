import type { QueryClient } from "@tanstack/react-query"
import { createRoute, createRouter, lazyRouteComponent, Outlet, redirect } from "@tanstack/react-router"

import { EnrollGate } from "@/features/accounts/must-enroll"
import { Accounts } from "@/features/accounts/page"
import { YourAccount } from "@/features/accounts/your-account"
import { Blocklists } from "@/features/blocklists/page"
import { CacheBrowser } from "@/features/cache/page"
import { cacheSearch } from "@/features/cache/view"
import { Devices } from "@/features/devices/page"
import { devicesSearch } from "@/features/devices/tabs"
import { NotFoundPage } from "@/components/feedback/not-found"
import { QueryLog } from "@/features/query-log/page"
import { AuditPage } from "@/features/audit/page"
import { Rules } from "@/features/rules/page"
import { LoginPage } from "@/features/session/login-page"
import { SetupPage } from "@/features/session/setup-page"
import { DnsClientPage } from "@/features/dns-client/page"
import { SearchLists } from "@/features/search-lists/page"
import { ServerLogPage } from "@/features/server-log/page"
import { SecretsPage } from "@/features/secrets/page"
import { SharedKeysPage } from "@/features/shared-keys/page"
import { searchParams } from "@/features/search-lists/ask"
import { SettingsForm } from "@/features/settings/form"
import { SignInPage } from "@/features/settings/sign-in"
import { AuthFrame } from "@/components/shell/auth-frame"
import { DashboardFrame } from "@/components/shell/dashboard-frame"
import { zonesSearch } from "@/features/zones/list-find"
import { Zones } from "@/features/zones/page"
import { ZonePage } from "@/features/zones/zone-page"
import { auditSearch, oldHistoryRedirect } from "@/lib/audit-filters"
import { parseSearch, stringifySearch, textKeys } from "@/lib/nav-target"
import { zoneRedirect } from "@/lib/navigation"
import { overviewSearch } from "@/lib/polling/overview-range"
import { logSearch } from "@/lib/polling/log-filters"
import { serverLogSearch } from "@/lib/polling/server-log-filters"
import { BLOCKING_SCOPE } from "@/features/settings/blocking"

import { CrashPage, FramedCrashPage, rootRoute } from "./root"

// The route table of the console. Two layout routes have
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
    <DashboardFrame gate={EnrollGate}>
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
// A settings page also reads the setting that the search box opens.
const settingsSearch = (search: Record<string, unknown>) => textKeys(search, ["tab", "setting"])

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
  component: lazyRouteComponent(() => import("@/features/overview/page"), "Overview"),
})
const queries = createRoute({ ...inFrame, path: "queries", validateSearch: logSearch, component: QueryLog })
const cache = createRoute({
  ...inFrame,
  path: "cache",
  validateSearch: cacheSearch,
  component: CacheBrowser,
})
const serverLog = createRoute({
  ...inFrame,
  path: "logs",
  validateSearch: serverLogSearch,
  component: ServerLogPage,
})
const blocklists = createRoute({ ...inFrame, path: "blocklists", component: Blocklists })
const rules = createRoute({ ...inFrame, path: "rules", validateSearch: tabSearch, component: Rules })
const devices = createRoute({ ...inFrame, path: "devices", validateSearch: devicesSearch, component: Devices })
const zones = createRoute({ ...inFrame, path: "zones", validateSearch: zonesSearch, component: Zones })
// Search lists keeps its view in the query string, because a DNS name holds dots.
const searchLists = createRoute({
  ...inFrame,
  path: "tools/search-lists",
  validateSearch: searchParams,
  component: SearchLists,
})
// The DNS client keeps nothing in the address, because the text of a server can hold a token.
const dnsClient = createRoute({ ...inFrame, path: "tools/dns-client", component: DnsClientPage })

// The page of one zone. A saved link of the old form, /zones/zone/?id=<id>, opens /zones/<id>/ in its
// place, and Back does not return to it. The route declares id for that link only. It also reads
// panel, a view key: a link of another page, such as one of Shared keys, names the panel that the
// page scrolls to, focuses and marks, and the page then takes the key out of the address. The tab and
// the search of the records (q and type) are view keys too.
const zone = createRoute({
  ...inFrame,
  path: "zones/$id",
  validateSearch: (search: Record<string, unknown>) => textKeys(search, ["id", "panel", "tab", "q", "type"]),
  beforeLoad: ({ params, search }) => {
    const target = zoneRedirect(params, search)
    if (target) throw redirect(target)
  },
  component: ZonePage,
})

const dns = createRoute({
  ...inFrame,
  path: "settings/dns",
  validateSearch: settingsSearch,
  component: () => <SettingsForm file="server" />,
})
const node = createRoute({
  ...inFrame,
  path: "settings/node",
  validateSearch: settingsSearch,
  component: () => <SettingsForm file="node" />,
})
// The single settings of blocking.toml. The Blocklists and Rules pages change its four lists.
const blocking = createRoute({
  ...inFrame,
  path: "settings/blocking",
  validateSearch: settingsSearch,
  component: () => <SettingsForm file="blocking" scope={BLOCKING_SCOPE} />,
})
const sharedKeys = createRoute({ ...inFrame, path: "settings/keys", component: SharedKeysPage })
const accounts = createRoute({ ...inFrame, path: "settings/accounts", component: Accounts })
const signIn = createRoute({
  ...inFrame,
  path: "settings/sign-in",
  validateSearch: settingsSearch,
  component: SignInPage,
})
const secrets = createRoute({ ...inFrame, path: "settings/secrets", component: SecretsPage })
const audit = createRoute({ ...inFrame, path: "settings/audit", validateSearch: auditSearch, component: AuditPage })
// The old address of the list of revisions, with its marked revision. It opens the tab "Revisions".
const history = createRoute({
  ...inFrame,
  path: "settings/history",
  validateSearch: (search: Record<string, unknown>) => textKeys(search, ["revision"]),
  beforeLoad: ({ search }) => {
    throw redirect(oldHistoryRedirect(search))
  },
})
const account = createRoute({ ...inFrame, path: "account", validateSearch: tabSearch, component: YourAccount })

const routeTree = rootRoute.addChildren({
  auth: auth.addChildren({ login, setup }),
  dashboard: dashboard.addChildren({
    overview,
    queries,
    cache,
    serverLog,
    blocklists,
    rules,
    devices,
    zones,
    zone,
    sharedKeys,
    searchLists,
    dnsClient,
    dns,
    node,
    blocking,
    accounts,
    signIn,
    secrets,
    audit,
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
    // Back and Forward bring a page back to where it was. The router keeps the
    // positions in sessionStorage. A position is no secret, so it can go to web
    // storage.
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
