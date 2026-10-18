// Where the dashboard sends a visitor without a session. After the user logs
// out, the login page opens with no next. Otherwise next holds the current
// page, so the user comes back to it after login.
export function loginAddress(pathname: string, loggedOut = false): string {
  if (loggedOut) return "/login/"
  return `/login/?next=${encodeURIComponent(pathname)}`
}
