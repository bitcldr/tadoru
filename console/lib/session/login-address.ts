// Where the 401 handler sends the user. On the login and setup pages a 401
// is the answer to a wrong password or a wrong setup token, so the page
// shows it and stays open: the answer is null.
const AUTH_PAGES = new Set(["/login", "/setup"])

export function loginAddress(pathname: string): string | null {
  const page = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname
  if (AUTH_PAGES.has(page)) return null
  return `/login/?next=${encodeURIComponent(pathname)}`
}
