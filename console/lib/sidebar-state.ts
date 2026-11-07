// The sidebar primitive of shadcn writes its open or hidden state to the
// cookie sidebar_state, as "true" or "false". It does not read it back,
// because it expects a server to do that. The console is a static export, so
// the dashboard layout reads the cookie in the browser with this function.
// The cookie holds no secret (ADR-003).

export const SIDEBAR_COOKIE_NAME = "sidebar_state"

// Returns false only when the cookie says "false". A missing or unknown
// value keeps the sidebar open, which is the default of the primitive. On a
// wide screen, "false" opens the console with the sidebar folded to its
// icons (decision 319). The sheet of a phone always starts closed.
export function sidebarOpenFromCookie(cookie: string): boolean {
  for (const part of cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=")
    if (name === SIDEBAR_COOKIE_NAME) return rest.join("=") !== "false"
  }
  return true
}
