import { createRoute, createRouter, lazyRouteComponent, Outlet, type RouteComponent } from "@tanstack/react-router"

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
import { BLOCKING_SCOPE } from "@/lib/settings/blocking"
import { parseSearch, stringifySearch } from "@/lib/nav-target"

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

// A page of the dashboard at a path, such as "settings/dns". An error in the page shows in the
// frame, so the sidebar stays.
function page(path: string, component: RouteComponent) {
  return createRoute({ getParentRoute: () => dashboard, path, component, errorComponent: FramedCrashPage })
}

const routeTree = rootRoute.addChildren([
  auth.addChildren([
    createRoute({ getParentRoute: () => auth, path: "login", component: LoginPage }),
    createRoute({ getParentRoute: () => auth, path: "setup", component: SetupPage }),
  ]),
  dashboard.addChildren([
    // Only the overview loads its code on demand, because Recharts is large.
    page(
      "/",
      lazyRouteComponent(() => import("@/components/overview/page"), "Overview"),
    ),
    page("queries", QueryLog),
    page("cache", CacheBrowser),
    page("blocklists", Blocklists),
    page("rules", Rules),
    page("devices", Devices),
    page("zones", Zones),
    page("zones/zone", ZonePage),
    page("settings/dns", () => <SettingsForm file="server" />),
    page("settings/node", () => <SettingsForm file="node" />),
    // The single settings of blocking.toml. The Blocklists and Rules pages change its four lists
    // (ADR-040).
    page("settings/blocking", () => <SettingsForm file="blocking" scope={BLOCKING_SCOPE} />),
    page("settings/accounts", AccountsPage),
    page("settings/history", History),
    page("account", YourAccount),
  ]),
])

// Every link ends in "/". The query string is plain text, so every value is a string, as it is in
// the address. No page of the router draws: the console has its own error and "not found" pages.
export function makeRouter() {
  return createRouter({
    routeTree,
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
