// The sidebar primitive of shadcn writes its open or hidden state to the
// cookie sidebar_state, as "true" or "false". It does not read it back,
// because it expects a server to do that. The console is a static export, so
// the dashboard layout reads the cookie in the browser with this function.
// The cookie holds no secret.

export const SIDEBAR_COOKIE_NAME = "sidebar_state"

// Returns false only when the cookie says "false". A missing or unknown
// value keeps the sidebar open, which is the default of the primitive. On a
// wide screen, "false" opens the console with the sidebar folded to its
// icons. The sheet of a phone always starts closed.
export function sidebarOpenFromCookie(cookie: string): boolean {
  for (const part of cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=")
    if (name === SIDEBAR_COOKIE_NAME) return rest.join("=") !== "false"
  }
  return true
}

// The groups of the sidebar that the user closed. Each group starts open, so the cookie names only
// the closed ones, such as "filter.tools", and a group of a later version starts open too. It holds
// no secret, and no cookie means that no group is closed.
const CLOSED_COOKIE_NAME = "sidebar_closed"
const CLOSED_COOKIE_MAX_AGE = 60 * 60 * 24 * 365

// The name of a group in the cookie: its label without the "nav." of the key.
function groupName(label: string): string {
  return label.replace(/^nav\./, "")
}

// Tells which of the labels the cookie names as closed. A name that is no group is passed over.
export function closedGroupsFromCookie(cookie: string, labels: readonly string[]): ReadonlySet<string> {
  const pair = cookie.split("; ").find((part) => part.startsWith(`${CLOSED_COOKIE_NAME}=`))
  const names = new Set(pair?.slice(CLOSED_COOKIE_NAME.length + 1).split("."))
  return new Set(labels.filter((label) => names.has(groupName(label))))
}

// The text that sets the cookie for document.cookie. It lasts a year after the last change.
export function closedGroupsCookie(closed: ReadonlySet<string>): string {
  const names = [...closed].map(groupName).join(".")
  return `${CLOSED_COOKIE_NAME}=${names}; path=/; max-age=${CLOSED_COOKIE_MAX_AGE}; samesite=lax`
}
